#!/usr/bin/env python3
"""Run independent Linux netns trials, retaining failures as well as goodput and latency."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import random
import statistics
import subprocess

ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Case:
    rtt: int
    loss: float
    transport: str
    profile: str
    seed: int
    burst: bool = False
    uplink: int | None = None


def plan(args):
    cases = []
    paths = [(rtt, loss, False, None) for rtt in args.rtt for loss in args.loss]
    if args.stress:
        # The bad state lasts four packets on average. Uplink is client -> server.
        paths += [(100, 1.0, True, None), (100, 0, False, max(1, args.rate // 10))]
    rng = random.Random(args.seed)
    for repeat in range(args.repeats):
        for index, (rtt, loss, burst, uplink) in enumerate(paths):
            seed = args.seed + 2 * (repeat * len(paths) + index)
            block = [Case(rtt, loss, t, p, seed, burst, uplink)
                     for t in args.transport for p in args.profile]
            rng.shuffle(block)
            cases.extend(block)
    return cases


def command(args, case, path):
    cmd = ['uv', 'run', '--no-project', str(ROOT/'tests/bench_local.py'),
           '--output', str(path), '--binary', str(args.binary),
           '--skip-direct', '--disable-offloads', '--netem-placement', 'ingress',
           '--workload', 'mixed', '--directions', 'download', '--modes', 'tun',
           '--transport-stats', '--rate-mbps', str(args.rate),
           '--rtt-ms', str(case.rtt), '--loss-percent', str(case.loss),
           '--seconds', str(args.seconds), '--flows', str(args.flows),
           '--tun-queue', str(args.tun_queue), '--repeats', '1', '--seed', str(case.seed)]
    if case.transport != 'h2':
        cmd.extend(['--h3', '--quic-cc', case.transport])
    policy = case.profile.removeprefix('paced-')
    cmd.extend(['--queue', 'throughput' if policy == 'paced' else policy])
    if 'paced' in case.profile:
        cmd.extend(['--vpn-rate-mbps', str(args.pace)])
    if case.burst:
        cmd.append('--burst-loss')
    if case.uplink:
        cmd.extend(['--uplink-mbps', str(case.uplink)])
    return cmd


def percentile(values, fraction):
    if not values:
        return None
    return sorted(values)[int((len(values)-1)*fraction)]


def summarize(case, record):
    samples = record['transport_samples']['server']
    for role in ('client', 'server'):
        observations = record['transport_samples'][role]
        if not observations or any(s.get('congestion', s['transport']) != case.transport
                                   for s in observations):
            raise ValueError(f'Missing or unexpected {role} telemetry')
    latency = record['latency']
    failures = sum(f['after_seconds'] >= 2 for f in latency['failures'])
    last = samples[-1]
    queue = last['queue']
    return dict(flow_drops=queue['flow_drops'],
                mean_flow_wait_us=(queue['flow_wait_us']/queue['scheduled_packets']
                                   if queue['scheduled_packets'] else None),
                mean_submission_wait_us=(queue['submission_wait_us']/queue['submissions']
                                         if queue['submissions'] else None),
                max_submission_wait_us=queue['max_submission_wait_us'],
                mbps=record['mbps'], probes_ms=latency['samples_ms'], failures=failures,
                server_rtt_p95_ms=percentile([s['rtt_us'] / 1000 for s in samples], .95),
                server_queue_peak=max(s['queued_bytes'] for s in samples),
                tcp_retransmissions=last.get('retransmissions'), quic_lost_packets=last.get('lost_packets'))


def run(args, index_case):
    index, case = index_case
    name = f'{index:03}-{case.transport}-{case.profile}'
    path = args.output/name
    row = dict(name=name, **asdict(case))
    cmd = command(args, case, path)
    with (args.output/(name+'.log')).open('w') as log:
        result = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT, cwd=ROOT)
    summary_file = path/'summary.json'
    if not summary_file.exists():
        raise RuntimeError(f'No cleanup report for {name}, inspect its log')
    summary = json.loads(summary_file.read_text())
    if not summary['cleanup']:
        raise RuntimeError(f'Namespace cleanup failed for {name}')
    if summary['binary_sha256'] != args.digest:
        raise RuntimeError('Binary changed during benchmark')
    if result.returncode:
        row['error'] = summary.get('failed_run') or f'process exited {result.returncode}'
    else:
        record, = summary['results']
        row.update(summarize(case, record))
    print(name, case.rtt, case.loss, row.get('error') or f"{row['mbps']:.2f} Mbit/s", flush=True)
    return row


def aggregate(rows):
    groups = {}
    for row in rows:
        key = (row['rtt'], row['loss'], row['burst'], row['uplink'], row['transport'], row['profile'])
        groups.setdefault(key, []).append(row)
    result = []
    for (rtt, loss, burst, uplink, transport, profile), trials in groups.items():
        ok = [row for row in trials if 'error' not in row]
        latencies = [ms for row in ok for ms in row['probes_ms']]
        result.append(dict(rtt=rtt, loss=loss, burst=burst, uplink=uplink,
                           transport=transport, profile=profile, trials=len(trials),
                           errors=len(trials)-len(ok), mbps=statistics.median(r['mbps'] for r in ok) if ok else None,
                           successful_probes=len(latencies), failed_probes=sum(r['failures'] for r in ok),
                           p50_ms=statistics.median(latencies) if latencies else None,
                           p95_ms=percentile(latencies, .95) if len(latencies) >= 20 else None))
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', required=True, type=Path)
    p.add_argument('--binary', required=True, type=Path)
    p.add_argument('--transport', nargs='+', choices=['h2','cubic','bbr'], default=['h2','cubic','bbr'])
    p.add_argument('--profile', nargs='+', choices=['throughput','responsive','paced','paced-responsive','fair','paced-fair','adaptive'],
                   default=['throughput'])
    p.add_argument('--rtt', nargs='+', type=int, default=[50,100,200,300])
    p.add_argument('--loss', nargs='+', type=float, default=[0,.1,1,3,5])
    p.add_argument('--stress', action='store_true', help='Include burst loss and asymmetric bandwidth')
    p.add_argument('--rate', type=int, default=20, help='Outer link rate in Mbit/s')
    p.add_argument('--pace', type=int, help='Inner pacing rate, default 85 percent of link rate')
    p.add_argument('--tun-queue', type=int, default=500)
    p.add_argument('--seconds', type=int, default=8)
    p.add_argument('--flows', type=int, default=1)
    p.add_argument('--repeats', type=int, default=1)
    p.add_argument('--seed', type=int, default=127)
    p.add_argument('--jobs', type=int, choices=range(1,5), default=1)
    args = p.parse_args()
    if args.pace is None:
        args.pace = max(1, args.rate * 85 // 100)
    if not (1 <= args.repeats <= 30 and 3 <= args.seconds <= 60 and 1 <= args.flows <= 16
            and 1 <= args.rate <= 10000 and 1 <= args.pace <= args.rate and 100 <= args.tun_queue <= 20000
            and all(0 <= r <= 1000 for r in args.rtt) and all(0 <= v <= 5 for v in args.loss)):
        p.error('Invalid trial parameters')
    cases = plan(args)
    if not 0 < args.seed < 2**32 - 2*len(cases):
        p.error('Seed is out of range')
    args.binary = args.binary.resolve(strict=True)
    args.digest = hashlib.sha256(args.binary.read_bytes()).hexdigest()
    args.output = args.output.resolve()
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    (args.output/'plan.json').write_text(json.dumps(dict(options=vars(args), cases=[asdict(c) for c in cases]),
                                                     default=str, indent=2))
    rows = []
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for row in pool.map(lambda item: run(args, item), enumerate(cases)):
            rows.append(row)
            temporary = args.output/'results.tmp'
            temporary.write_text(json.dumps(dict(rows=rows, groups=aggregate(rows)), indent=2))
            temporary.replace(args.output/'results.json')
    if any('error' in row for row in rows):
        raise SystemExit('One or more trials failed. See results.json and the corresponding logs.')


if __name__ == '__main__':
    main()
