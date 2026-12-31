from collections import namedtuple

from httpreplay.cobweb import bytes_to_str
from httpreplay.smegma import TLSStream


def test_bytes_to_str_preserves_all_bytes():
    expected = "".join(chr(i) for i in range(256))
    assert bytes_to_str(bytes(range(256))) == expected
    assert bytes_to_str(bytearray(range(256))) == expected
    assert bytes_to_str(b"") == ""
    assert bytes_to_str(None) is None


def test_tls_record_queue_order():
    record = namedtuple("Record", "type data")
    stream = TLSStream()
    stream.sent += [record(22, b""), record(20, b""), record(23, b"a"), record(23, b"b")]
    stream.recv += [record(20, b""), record(23, b"c"), record(23, b"d")]
    assert stream.state_client(None, 0)
    assert stream.state == "server"
    assert stream.state_server(None, 0)
    assert stream.state == "decrypt"
    assert [r.data for r in stream.sent] == [b"a", b"b"]
    assert [r.data for r in stream.recv] == [b"c", b"d"]
    stream.state_done(None, 0)
    assert not stream.sent and not stream.recv


def test_tls_record_lists_preserve_tail_on_error():
    import pytest

    record = namedtuple("Record", "type data")
    stream = TLSStream()
    assert stream.sent == stream.recv == []
    stream.sent = [record(20, b""), record(23, b"a"), record(23, b"b")]
    stream.recv = [record(23, b"c")]
    assert stream.state_client(None, 0)

    def fail(record_type, data):
        raise ValueError("decrypt failed")

    stream.tls.decrypt_client = fail
    with pytest.raises(ValueError, match="decrypt failed"):
        stream.state_stream(None, 0)
    assert stream.sent == [record(23, b"b")]
    assert stream.recv == [record(23, b"c")]


def test_change_cipher_spec_consumes_invalid_record_only_once():
    import pytest

    record = namedtuple("Record", "type")
    stream = TLSStream()
    for records, process in ((stream.sent, stream.state_client), (stream.recv, stream.state_server)):
        records.extend([record(22), object(), record(20)])
        with pytest.raises(AttributeError):
            process(None, 0)
        assert records == [record(20)]
        assert process(None, 0)
        assert not records
