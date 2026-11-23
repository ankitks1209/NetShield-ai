"""Actual Zeek integration, using synthetic PCAP records without sending packets."""
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from zeek_reader import ZeekLogReader
from sensor_health import parser_for
from flow_features import from_zeek, from_unsw
from flow_geometry import derive_geometry
import numpy as np
import pandas as pd


def checksum(data):
    words = struct.unpack('!' + 'H' * (len(data) // 2), data)
    value = sum(words)
    while value >> 16: value = (value & 65535) + (value >> 16)
    return (~value) & 65535


def udp_frame(source, destination, source_port, destination_port, payload):
    udp = struct.pack('!HHHH', source_port, destination_port, len(payload) + 8, 0) + payload
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0,
                         socket.inet_aton(source), socket.inet_aton(destination))
    header = header[:10] + struct.pack('!H', checksum(header)) + header[12:]
    return bytes.fromhex('0200000000020200000000010800') + header + udp


def tcp_frame(source, destination, source_port, destination_port, sequence, acknowledgment, flags, payload=b''):
    source_ip, destination_ip = socket.inet_aton(source), socket.inet_aton(destination)
    tcp = struct.pack('!HHIIBBHHH', source_port, destination_port, sequence, acknowledgment, 0x50, flags, 65535, 0, 0) + payload
    pseudo = source_ip + destination_ip + struct.pack('!BBH', 0, 6, len(tcp))
    data = pseudo + tcp
    if len(data) % 2: data += b'\0'
    tcp = tcp[:16] + struct.pack('!H', checksum(data)) + tcp[18:]
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, source_ip, destination_ip)
    header = header[:10] + struct.pack('!H', checksum(header)) + header[12:]
    return bytes.fromhex('0200000000020200000000010800') + header + tcp


@unittest.skipUnless(shutil.which('zeek'), 'Zeek executable is not installed')
class ActualZeekTests(unittest.TestCase):
    def test_tcp_retransmission_preserves_packet_counts_and_distinct_byte_meanings(self):
        originator = ('192.0.2.1', '198.51.100.2', 43000, 9999)
        responder = ('198.51.100.2', '192.0.2.1', 9999, 43000)
        request, answer = b'request!', b'answer-data!'
        frames = [tcp_frame(*originator, 1000, 0, 0x02),
                  tcp_frame(*responder, 4000, 1001, 0x12),
                  tcp_frame(*originator, 1001, 4001, 0x10),
                  tcp_frame(*originator, 1001, 4001, 0x18, request),
                  tcp_frame(*originator, 1001, 4001, 0x18, request),  # retransmission
                  tcp_frame(*responder, 4001, 1009, 0x18, answer),
                  tcp_frame(*originator, 1009, 4013, 0x10),
                  tcp_frame(*originator, 1009, 4013, 0x14)]  # reset ends connection
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            capture = root / 'tcp.pcap'
            with capture.open('wb') as handle:
                handle.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
                for i, packet in enumerate(frames):
                    handle.write(struct.pack('<IIII', 1700000000, i * 100000, len(packet), len(packet)))
                    handle.write(packet)
            for mode in ['json', 'tsv']:
                output = root / mode; output.mkdir()
                subprocess.run([shutil.which('zeek'), '-r', str(capture), '-e',
                                f'redef LogAscii::use_json = {"T" if mode == "json" else "F"};'],
                               cwd=output, check=True, capture_output=True, timeout=30)
                reader = ZeekLogReader(output / 'conn.log')
                try:
                    events = reader.poll()
                    self.assertFalse([event for event in events if event.kind == 'error'])
                    flows = [event.flow for event in events if event.kind == 'flow']
                    self.assertEqual(len(flows), 1)
                    flow = flows[0]
                    self.assertEqual((flow['Fwd Packets'], flow['Bwd Packets']), (6, 2))
                    self.assertEqual((flow['Fwd Bytes'], flow['Bwd Bytes']), (len(request), len(answer)))
                    self.assertEqual(flow['Fwd IP Bytes'], 6 * 40 + 2 * len(request))
                    self.assertEqual(flow['Bwd IP Bytes'], 2 * 40 + len(answer))
                    self.assertEqual(flow['missed_bytes'], 0)
                    self.assertGreater(flow['Flow Duration'], .49)
                    self.assertLess(flow['Flow Duration'], .71)
                    self.assertEqual(from_zeek(flow)['originator_packets'], 6)
                finally: reader.close()

    def test_sensor_policy_produces_parseable_health_logs_for_sustained_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            capture = root / 'sustained.pcap'
            pairs = 1000
            with capture.open('wb') as handle:
                handle.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
                for index in range(pairs):
                    # Distinct bidirectional UDP flows, spanning 100 capture seconds.
                    for direction in range(2):
                        endpoints = ('192.0.2.1', '198.51.100.2', 30000 + index, 9999) if not direction else ('198.51.100.2', '192.0.2.1', 9999, 30000 + index)
                        packet = udp_frame(*endpoints, b'netshield fixture')
                        microseconds = (index % 10) * 100000 + direction * 1000
                        handle.write(struct.pack('<IIII', 1700000000 + index // 10, microseconds, len(packet), len(packet)))
                        handle.write(packet)
            policy = Path(__file__).resolve().parents[2] / 'sensor/netshield.zeek'
            for mode in ['json', 'tsv']:
                output = root / mode; output.mkdir()
                command = [shutil.which('zeek'), '-r', str(capture), str(policy)]
                if mode == 'tsv': command += ['-e', 'redef LogAscii::use_json = F;']
                subprocess.run(command, cwd=output, check=True, capture_output=True, timeout=30)
                parsed = {}
                for kind in ['conn', 'stats', 'capture_loss']:
                    reader = ZeekLogReader(output / f'{kind}.log', parser_factory=parser_for(kind)) if kind != 'conn' else ZeekLogReader(output / 'conn.log')
                    samples, errors = [], []
                    try:
                        while True:
                            events = reader.poll()
                            if not events: break
                            samples.extend(event.flow for event in events if event.kind == 'flow')
                            errors.extend(event.error for event in events if event.kind == 'error')
                    finally: reader.close()
                    self.assertFalse(errors, (kind, errors))
                    self.assertTrue(samples, kind)
                    parsed[kind] = samples
                self.assertEqual(len(parsed['conn']), pairs)
                self.assertEqual(sum(flow['Fwd Packets'] + flow['Bwd Packets'] for flow in parsed['conn']), pairs * 2)
                self.assertTrue(all(row['packets_dropped'] is None for row in parsed['stats']))
                self.assertTrue(all(row['evidence'] == 'insufficient_tcp_acks' for row in parsed['capture_loss']))

    def test_generated_capture_has_equivalent_json_and_tsv_flows(self):
        question = b'\x07example\x04test\x00\x00\x01\x00\x01'
        query = struct.pack('!HHHHHH', 1234, 0x0100, 1, 0, 0, 0) + question
        answer = struct.pack('!HHHHHH', 1234, 0x8180, 1, 1, 0, 0) + question
        answer += b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + socket.inet_aton('203.0.113.10')
        packets = [udp_frame('192.0.2.1', '198.51.100.2', 53000, 53, query),
                   udp_frame('198.51.100.2', '192.0.2.1', 53, 53000, answer)]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            capture = root / 'fixture.pcap'
            with capture.open('wb') as handle:
                handle.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
                for index, packet in enumerate(packets):
                    handle.write(struct.pack('<IIII', 1700000000, index * 250000, len(packet), len(packet)))
                    handle.write(packet)
            results = []
            for mode in ['json', 'tsv']:
                output = root / mode; output.mkdir()
                command = [shutil.which('zeek'), '-r', str(capture)]
                if mode == 'json': command += ['-e', 'redef LogAscii::use_json = T;']
                subprocess.run(command, cwd=output, check=True, capture_output=True, timeout=30)
                reader = ZeekLogReader(output / 'conn.log')
                try:
                    events = reader.poll()
                    self.assertFalse([event for event in events if event.kind == 'error'])
                    flows = [event.flow for event in events if event.kind == 'flow']
                    self.assertEqual(len(flows), 1)
                    flow = flows[0]
                    self.assertEqual((flow['Source IP'], flow['Destination IP']), ('192.0.2.1', '198.51.100.2'))
                    self.assertEqual((flow['Fwd Packets'], flow['Bwd Packets']), (1, 1))
                    self.assertEqual(flow['Protocol'], 'UDP')
                    self.assertAlmostEqual(flow['Flow Duration'], 0.25)
                    # UDP payload and IP bytes have distinct units. Validate
                    # against the actual generated packet, not just JSON/TSV
                    # equality (both parsers could otherwise share a bug).
                    self.assertEqual(flow['Fwd Bytes'], len(query))
                    self.assertEqual(flow['Bwd Bytes'], len(answer))
                    self.assertEqual(flow['Fwd IP Bytes'], len(query) + 28)
                    self.assertEqual(flow['Bwd IP Bytes'], len(answer) + 28)
                    expected = from_unsw({'dur': .25, 'spkts': 1, 'dpkts': 1, 'proto': 'udp'})
                    actual = from_zeek(flow)
                    self.assertEqual(actual, expected)
                    np.testing.assert_array_equal(derive_geometry(pd.DataFrame([actual])),
                                                  derive_geometry(pd.DataFrame([expected])))
                    results.append(flow)
                finally: reader.close()
            for key in ['Source Port', 'Destination Port', 'Fwd Bytes', 'Bwd Bytes', 'Fwd IP Bytes', 'Bwd IP Bytes', 'connection_state']:
                self.assertEqual(results[0][key], results[1][key], key)
