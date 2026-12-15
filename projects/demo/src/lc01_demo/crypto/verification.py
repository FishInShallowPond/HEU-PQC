"""Portable, versioned evidence bundles; reuse the live record/file decoder."""
import hashlib
from lc01_demo.crypto.records import (
    DEFAULT_RECORD_CIPHER, HEADER, MAX_FILE_BYTES, RECORD_FILE_BEGIN, RECORD_TEXT, TAG_BYTES,
    VERIFICATION_FORMAT as FORMAT, TextExchange, _FILE_BEGIN, record_cipher,
)

def bundle_from_record(record):
    if 'verification' in record:
        return record['verification']
    details = ([{'packet_hex': record['delivered_packet_hex'], 'nonce_hex': record['nonce_hex']}]
               if record['kind'] == 'text' else [
                   {'packet_hex': item.get('delivered_packet_hex', item['header_hex'] + item['ciphertext_hex'] + item['tag_hex']),
                    'nonce_hex': item['nonce_hex']} for item in record['packet_details']])
    return {'format': FORMAT, 'kind': record['kind'],
            'symmetric_algorithm': record.get('symmetric_algorithm', DEFAULT_RECORD_CIPHER),
            'packets': details}

def verify_bundle(bundle, key_hex):
    if bundle.get('format') != FORMAT or bundle.get('kind') not in ('text', 'file'):
        raise ValueError('不支持的验证数据格式')
    items = bundle['packets']
    if not isinstance(items, list) or not items or len(items) > 1024:
        raise ValueError('记录数量无效')
    algorithm = bundle.get('symmetric_algorithm', DEFAULT_RECORD_CIPHER)
    cipher, key_bytes = record_cipher(algorithm)
    packets = [bytes.fromhex(item['packet_hex']) for item in items]
    if sum(map(len, packets)) > MAX_FILE_BYTES + 1024*1024: raise ValueError('验证数据过大')
    if any(len(packet) < HEADER.size + TAG_BYTES for packet in packets): raise ValueError('报文截断')
    first = HEADER.unpack(packets[0][:HEADER.size])
    if first[3] not in (0, 1): raise ValueError('方向无效')
    sender = 'A' if first[3] == 0 else 'B'
    if isinstance(key_hex, dict):
        if key_hex.get('symmetric_algorithm', DEFAULT_RECORD_CIPHER) != algorithm:
            raise ValueError('密钥资料与验证报文的对称加密算法不一致')
        direction = 'a_to_b' if sender == 'A' else 'b_to_a'
        key_hex = key_hex.get(f'{direction}_key_hex', key_hex.get(f'{direction}_aes_hex'))
    key_error = f'{algorithm} 需要 {2 * key_bytes} 个 HEX 字符的方向密钥'
    if not isinstance(key_hex, str):
        raise ValueError(key_error)
    key = bytes.fromhex(key_hex.strip())
    if len(key) != key_bytes:
        raise ValueError(key_error)
    nonces = [bytes.fromhex(item['nonce_hex']) for item in items]
    prefix = nonces[0][:4]
    for packet, nonce in zip(packets, nonces):
        seq = HEADER.unpack(packet[:HEADER.size])[5]
        if len(nonce) != 12 or nonce != prefix + seq.to_bytes(8, 'big'): raise ValueError('Nonce与序号不符')
    # This isolated decoder has its own sequence state; never changes a live session.
    exchange = TextExchange(b'x'*32, b'x'*32, b't'*32, b't'*32, symmetric_algorithm=algorithm)
    receiver = exchange._b if sender == 'A' else exchange._a
    source = exchange._a if sender == 'A' else exchange._b
    receiver.session_id = first[4]
    receiver._rx_key, receiver._rx_cipher = key, cipher(key)
    receiver._rx_prefix, source._tx_prefix = prefix, prefix
    receiver._rx_sequence = first[5]
    try:
        if bundle['kind'] == 'text':
            if len(packets) != 1: raise ValueError('文本只能包含一条记录')
            return {'kind': 'text', 'text': receiver.decrypt(packets[0], RECORD_TEXT).decode('utf-8')}
        if first[2] != RECORD_FILE_BEGIN: raise ValueError('缺少文件开始记录')
        # Authenticate metadata before parsing it; the shared decoder authenticates it again.
        plain = receiver._rx_cipher.decrypt(nonces[0], packets[0][HEADER.size:], packets[0][:HEADER.size])
        _, _, total, digest, _, chunks, ml, nl = _FILE_BEGIN.unpack_from(plain)
        mime = plain[_FILE_BEGIN.size:_FILE_BEGIN.size+ml].decode('ascii')
        name = plain[_FILE_BEGIN.size+ml:_FILE_BEGIN.size+ml+nl].decode('utf-8')
        records = [(HEADER.unpack(packet[:HEADER.size])[2], packet) for packet in packets]
        record = exchange._receive_file(sender, name, mime, total, digest, chunks, records, records, 'none', receiver)
        if not record['ok']: raise ValueError(record['message'])
        data = exchange.payload(record['payload_id'])
        return {'kind': 'file', 'data': data, 'filename': name, 'sha256': hashlib.sha256(data).hexdigest()}
    finally:
        exchange.close()
