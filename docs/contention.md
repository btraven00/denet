# CPU contention

Whether other processes used the CPUs your job was given, and how much.

## Why you would want this

A benchmark on a shared machine usually gets a reserved set of cores: a
socket, a `taskset` range, a scheduler allocation. The reservation is a
convention, not a guarantee. A colleague's unpinned job, a cron task or a
monitoring agent can still be scheduled on those cores, and the run then
measures your code plus their load. The timing looks plausible, so nothing
tells you to throw it away.

denet reports **foreign CPU time**: the CPU time that processes outside the
monitored job spent on the job's CPUs, as a share of what those CPUs could
deliver. That gives a benchmark a rule it can apply mechanically: run, read
one number, and repeat the run if the number is over your threshold.

It needs no privileges and no setup, and it is collected on every run. Linux
only.

## Quick start

Pin the job and run it under denet:

```sh
denet -o run.jsonl run taskset -c 14,15 ./my-benchmark
```

The summary at the end has one more row:

```
 Avg CPU Usage             181.2%
 Foreign CPU time          0.38% of the job's CPUs
```

The same run with a second load pinned to the same two cores:

```
 Avg CPU Usage             136.3%
 Foreign CPU time          25.33% of the job's CPUs
```

The job got about 136% of its 200%, and a quarter of the two cores went to
someone else. That run should be repeated.

Without pinning there is no reserved set to compare against, and denet says so
rather than print a number:

```
 Foreign CPU time          n/a (job not pinned)
```

## Using it as a pass/fail rule

`denet stats` reads a saved run. With `--json` it prints the summary, which
has a `cpu_contention` object:

```sh
denet --json stats run.jsonl | jq .cpu_contention
```

```json
{
  "foreign_cpu_secs": 0.07,
  "capacity_cpu_secs": 18.27,
  "pinned": true,
  "foreign_cpu_fraction": 0.0038
}
```

| Field | Meaning |
|---|---|
| `foreign_cpu_secs` | CPU seconds used on the job's CPUs by processes outside the job |
| `capacity_cpu_secs` | CPU seconds those CPUs could deliver over the run (CPUs × wall time) |
| `pinned` | the job was confined to a strict subset of the machine's CPUs for the whole run |
| `foreign_cpu_fraction` | `foreign_cpu_secs / capacity_cpu_secs`; left out when `pinned` is false |

To accept or reject a run in a script:

```sh
if denet --json stats run.jsonl |
   jq -e '.cpu_contention | .pinned and .foreign_cpu_fraction < 0.02' >/dev/null
then
  echo "clean run"
else
  echo "contended or not pinned: repeat"
fi
```

The check fails for an unpinned run as well, which is what you want: a run
that was not confined cannot be shown to be clean.

### Choosing the threshold

The value is never exactly zero. Kernel work on those cores (interrupts, timer
ticks) counts as foreign, and so does the noise of reading two counters at
slightly different moments. Measure the floor on your machine: run a pinned
job on an otherwise idle machine a few times and look at the fraction. On a
16-CPU laptop, a two-core job read 0.2% to 0.6% when nothing else was pinned
there, and 25% with a competing two-core load. Put the threshold a few times
above your idle floor.

The fraction does not depend on the sampling interval (`-i` / `-m`), so a
threshold chosen at one setting holds at another.

## Where the time went

Each tree sample in the JSONL file carries the same counters for its own
interval, so you can see when the interference happened:

```sh
jq -c 'select(.kind == "tree") | .aggregated.cpu_contention // empty' run.jsonl
```

```json
{"foreign_cpu_secs":0.0,"capacity_cpu_secs":0.24,"pinned":true}
{"foreign_cpu_secs":0.02,"capacity_cpu_secs":0.24,"pinned":true}
```

The first sample has no `cpu_contention`: it only takes the baseline.

With `--exclude-children` the lines are `sample` records and the field is at
the top level (`select(.kind == "sample") | .cpu_contention`). The other
metrics then cover the main process only, but contention is still measured
against the whole process tree: the job's own children are never foreign.

## How the job gets its CPU set

denet reads the CPU affinity of the monitored process on every sample.
Anything that confines the process works:

- **`taskset` or `numactl` in the command**: `denet run taskset -c 0-7 cmd`.
  The wrapper pins itself and then becomes the command, so denet sees the
  pinned set.
- **A scheduler or container that confines the job** to a CPU set (a cgroup
  cpuset, CPU binding in a batch system). The job inherits the set and so does
  denet. denet's own CPU time is then subtracted along with the job's, so the
  monitor does not show up as interference.
- **Pinning denet itself**: `taskset -c 0-7 denet run cmd`. Same as above: the
  job inherits the set and denet's own time is subtracted.

If denet's CPUs only partly overlap the job's, denet cannot tell how much of
its own time landed on the job's cores, and all of it counts as foreign. Pin
the job in the command in that case.

## What the number does not tell you

It is an **upper bound** on interference from other processes:

- Interrupts and other kernel work on those cores count as foreign, and so
  does steal time on a virtual machine.
- A child that leaves the job without being waited for (a daemon that detaches)
  is no longer part of the job; its CPU time counts as foreign from then on.
- Only the affinity of the job's main process is read. If a child widens its
  own affinity and runs elsewhere, the result is not reliable.

It covers CPU time only. A neighbour on other cores can still slow the job
through shared cache, memory bandwidth or frequency scaling, and none of that
appears here. The `psi_cpu` and `perf` fields of each sample (see the
[data format](https://github.com/btraven00/denet/blob/main/docs/data-format.md))
help with those.

How the value is computed, step by step, is in
[CPU measurement](https://github.com/btraven00/denet/blob/main/docs/cpu-measurement.md#foreign-cpu-time-contention).
