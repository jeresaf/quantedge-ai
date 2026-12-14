import unittest
from quantedge.intelligence_performance import distribution

class PerformanceDistributionTests(unittest.TestCase):
    def test_nearest_rank_and_unsorted_samples(self):
        self.assertEqual(distribution([10,2,4,1]),{"count":4,"min_ns":1,
            "max_ns":10,"p50_ns":2,"p95_ns":10,"p99_ns":10})

    def test_single_and_invalid_samples(self):
        self.assertEqual(distribution([7])["p99_ns"],7)
        for invalid in ([],[True],[-1],[1.0]):
            with self.assertRaises(ValueError):
                distribution(invalid)
