"""I_Mortal server construction ordering; fake server, no bind or TLS."""
import unittest
from unittest.mock import patch
import imortal_custody.mtls as module


class Tests(unittest.TestCase):
    def factory(self, allocate, events, **options):
        class FakeServer:
            def __init__(self, address, handler):
                events.append('construct')
                self.address = address
        with patch.object(module, 'tls_context'), \
             patch.object(module, 'ThreadingHTTPServer', FakeServer), \
             patch.object(module.threading, 'BoundedSemaphore', allocate):
            return module.checkpoint_server(('public-fixture', 1), context=object(),
                                            protocol=object(), **options)

    def test_capacity_allocated_before_server_construction(self):
        events = []
        capacity = object()
        def allocate(limit):
            events.append(('capacity', limit))
            return capacity
        server = self.factory(allocate, events)
        self.assertEqual(events, [('capacity', 16), 'construct'])
        self.assertIs(server.slots, capacity)
        self.assertTrue(server.daemon_threads)

    def test_capacity_allocation_failure_never_constructs_server(self):
        events = []
        def allocate(limit):
            events.append('allocation-failure')
            raise MemoryError('public fixture')
        with self.assertRaises(MemoryError):
            self.factory(allocate, events)
        self.assertEqual(events, ['allocation-failure'])

    def test_invalid_limits_never_allocate_or_construct(self):
        for limit in (True, False, 0, 129, -1, 1.5, '16', None):
            with self.subTest(limit=limit):
                events = []
                def allocate(value):
                    events.append('unexpected-allocation')
                with self.assertRaises(module.CustodyDenied):
                    self.factory(allocate, events, max_connections=limit)
                self.assertEqual(events, [])

    def test_boundary_limits_preserved(self):
        for limit in (1, 128):
            events = []
            def allocate(value):
                events.append(('capacity', value))
                return object()
            self.factory(allocate, events, max_connections=limit)
            self.assertEqual(events, [('capacity', limit), 'construct'])


if __name__ == '__main__':
    unittest.main()
