"""Run from the repository root with python3 -m unittest discover -s tests."""

import json
import sys
import unittest
from ipaddress import ip_address
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from dns import rcode, rdatatype

ROOT = Path(__file__).resolve().parents[1]
with patch.object(sys, 'path', [str(ROOT / 'examples'), str(ROOT / 'agents')] + sys.path):
    import dns_agent
    import dnstap_agent
    import dnstap2json


CLIENT = '192.0.2.1'
OTHER = '192.0.2.2'
ALIAS = 'www.example.'
TARGET = 'cdn.example.'
ADDRESS = '192.0.2.80'


def name(value):
    return SimpleNamespace(to_text=lambda: value)


class Answer(list):
    def __init__(self, owner, rdtype, value):
        super().__init__([name(value)])
        self.name = name(owner)
        self.rdtype = rdtype


def packet(client, question, *answers, status=rcode.NOERROR, qtype=rdatatype.A):
    response = SimpleNamespace(
        question=[SimpleNamespace(name=name(question), rdtype=qtype)],
        answer=answers, rcode=lambda: status)
    fields = dict(type=dnstap2json.JSONMapper.MESSAGE_TYPE,
                  query_address=ip_address(client), response_message=(response, b''))
    return SimpleNamespace(field=lambda key: (None, fields[key]))


class TelemetryTests(unittest.TestCase):
    def setUp(self):
        clock = patch.object(dnstap_agent, 'time', return_value=100)
        clock.start()
        self.addCleanup(clock.stop)
        self.mapper = dnstap_agent.MyMapper()
        self.mapper.mapping = dnstap2json.CNAMEMapping()
        self.cname = Answer(ALIAS, rdatatype.CNAME, TARGET)
        self.address = Answer(TARGET, rdatatype.A, ADDRESS)
        with patch.object(dns_agent, 'RedisHandler') as handler:
            handler.return_value.ADDRESS_RECORDS = {'A', 'AAAA'}
            self.consumer = dns_agent.Consumer()
            self.consumer.initialize(None, None)
        self.redis = self.consumer.redis

    def send(self, event):
        self.assertTrue(self.mapper.filter(event))
        message, = self.mapper.map_fields(event)
        self.consumer.process_message(json.dumps(message), '127.0.0.1')
        return message

    def test_nxdomain_without_address(self):
        self.send(packet(CLIENT, 'Missing.Example.', status=rcode.NXDOMAIN))
        self.redis.submit.assert_called_once_with(
            self.redis.nx_to_redis, CLIENT, 'missing.example.')

    def test_incomplete_answer_still_ignored(self):
        self.send(packet(CLIENT, ALIAS, self.cname))
        self.redis.submit.assert_not_called()

    def test_cross_client_backfill(self):
        self.send(packet(CLIENT, ALIAS, self.cname, self.address))
        self.redis.submit.reset_mock()
        result = self.send(packet(OTHER, TARGET, self.address))
        self.assertEqual(result['bkf'], 0)
        self.redis.submit.assert_called_once_with(
            self.redis.answer_to_redis, OTHER, [TARGET, ADDRESS])

    def test_cross_client_forward_fill(self):
        self.send(packet(CLIENT, TARGET, self.address))
        self.redis.submit.reset_mock()
        result = self.send(packet(OTHER, ALIAS, self.cname))
        self.assertNotIn('address', result)
        self.redis.submit.assert_not_called()

    def test_same_client_backfill(self):
        self.send(packet(CLIENT, ALIAS, self.cname, self.address))
        result = self.send(packet(CLIENT, TARGET, self.address))
        self.assertEqual(result['bkf'], 1)
        self.assertEqual(result['chain'], [TARGET, ALIAS])

    def test_same_client_forward_fill(self):
        self.send(packet(CLIENT, TARGET, self.address))
        result = self.send(packet(CLIENT, ALIAS, self.cname))
        self.assertEqual(result['address'], ADDRESS)

    def test_deduplication_is_per_client(self):
        event = packet(CLIENT, TARGET, self.address)
        self.send(event)
        self.assertFalse(self.mapper.filter(event))
        self.send(packet(OTHER, TARGET, self.address))
        self.assertEqual(self.redis.submit.call_count, 2)

    def test_ipv6_nxdomain(self):
        self.send(packet('2001:db8::1', ALIAS, status=rcode.NXDOMAIN, qtype=rdatatype.AAAA))
        self.redis.submit.assert_called_once_with(
            self.redis.nx_to_redis, '2001:db8::1', ALIAS)

    def test_ignored_nxdomain(self):
        self.consumer.ignore = ['example.']
        self.send(packet(CLIENT, ALIAS, status=rcode.NXDOMAIN))
        self.redis.submit.assert_not_called()

    def test_eviction_keeps_newer_observation(self):
        cache = self.mapper.mapping
        cache.MAX_CACHE = 2
        self.send(packet(CLIENT, ALIAS, self.cname))
        self.send(packet(CLIENT, ALIAS, self.cname, qtype=rdatatype.AAAA))
        self.send(packet(OTHER, TARGET, self.address))
        self.assertEqual(len(cache.mappings), 2)
        self.assertEqual(cache.reverse[ip_address(CLIENT), TARGET][0], ALIAS)
        self.assertEqual(cache.forward[ip_address(CLIENT), ALIAS][0], [TARGET])
