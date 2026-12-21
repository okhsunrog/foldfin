"""Fast tests of benchmark planning and reporting. No sockets or privileges."""
from argparse import ArgumentTypeError, Namespace
from bench_local import stage, stage_results
import unittest

from bench_matrix import Case, aggregate, plan, summarize


class MatrixTests(unittest.TestCase):
    def test_dynamic_windows_exclude_warmup_and_count_failures_by_start(self):
        config = [stage('100:50:0'), stage('3:100:1')]
        data = dict(bulk_flows=[dict(start=8, per_second_mbps=[80, 90, 3, 1])],
                    probes=[dict(start=9, ms=100), dict(start=10, ms=50),
                            dict(start=11.99, ms=150), dict(start=14, ms=200)],
                    latency=dict(failures=[dict(start=12)]))
        fast, slow = stage_results(config, [0, 2.05], data, 4)
        self.assertEqual((fast['mbps'], fast['median_ms'], fast['successes']), (85, 100, 2))
        self.assertEqual((slow['mbps'], slow['median_ms'], slow['failures']), (2, None, 1))
        self.assertEqual(slow['applied'], 2.05)
        for invalid in ['0:0:0', '10:20', '10:nan:0', '10:100:101', '1:-1:1']:
            with self.assertRaises(ArgumentTypeError):
                stage(invalid)

    def test_pairs_share_seeds_and_repeat_changes_them(self):
        args = Namespace(rtt=[50, 100], loss=[0, 1], repeats=2, rate=20, stress=True,
                         transport=['h2', 'cubic', 'bbr'], profile=['throughput', 'paced-fair'], seed=127)
        trials = plan(args)
        self.assertEqual(trials, plan(args))
        self.assertEqual(len(trials), 72)
        for i in range(0, len(trials), 6):
            block = trials[i:i+6]
            self.assertEqual(len({(t.transport, t.profile) for t in block}), 6)
            self.assertEqual(len({(t.rtt, t.loss, t.seed, t.burst, t.uplink) for t in block}), 1)
        self.assertEqual(len({t.seed for t in trials}), 12)

    def test_failed_trials_and_missing_latency_stay_visible(self):
        case = dict(rtt=50, loss=1, burst=False, uplink=None, transport='h2', profile='throughput')
        group, = aggregate([dict(case, error='timeout'),
                            dict(case, mbps=0, failures=2, probes_ms=[])])
        self.assertEqual(group['trials'], 2)
        self.assertEqual(group['errors'], 1)
        self.assertEqual(group['failed_probes'], 2)
        self.assertEqual(group['mbps'], 0)
        self.assertIsNone(group['p50_ms'])
        self.assertIsNone(group['p95_ms'])

    def test_transport_check_and_warmup_filter(self):
        case = Case(100, 0, 'bbr', 'paced-fair', 1)
        sample = dict(transport='h3', congestion='bbr', rtt_us=100000, queued_bytes=42,
                      queue=dict(flow_drops=2, scheduled_packets=4, flow_wait_us=100,
                                 submissions=0, max_submission_wait_us=0))
        record = dict(transport_samples=dict(client=[sample], server=[sample]), mbps=12,
                      latency=dict(samples_ms=[75], failures=[dict(after_seconds=1), dict(after_seconds=3)]))
        result = summarize(case, record)
        self.assertEqual(result['failures'], 1)
        self.assertEqual(result['mean_flow_wait_us'], 25)
        self.assertIsNone(result['mean_submission_wait_us'])
        record['transport_samples']['client'] = [dict(sample, congestion='cubic')]
        with self.assertRaises(ValueError):
            summarize(case, record)


if __name__ == '__main__':
    unittest.main()
