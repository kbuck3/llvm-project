# Source-based code coverage for a BPF program

An end-to-end demo of BPF profile instrumentation
([llvm/llvm-project#251552](https://github.com/llvm/llvm-project/pull/251552)).
It compiles a BPF program with coverage instrumentation, links and loads it
with libbpf, runs it in the kernel, reads the counters back out of a BPF map,
and shows line coverage with `llvm-cov`.

## Files

| File | Purpose |
|---|---|
| `prog.bpf.c` | The BPF program: a `getpid()` tracepoint that counts calls made by processes named `covdemo`, split into multiples of three and others. |
| `covdemo.c` | Calls `getpid()` N times to trigger the program. |
| `run.sh` | Runs all the steps below. |
| `bpf_profdata.py` | Turns the counter map dump into an `llvm-profdata` text profile. |
| `output.txt` | Output of a run. |

## Requirements

- clang, `llvm-profdata` and `llvm-cov` built with the BPF target from the
  PR branch.
- `bpftool`
- root (through `sudo`), and a kernel with BTF and the
  `syscalls/sys_enter_getpid` tracepoint.
- A host C compiler (`gcc`) and `python3`.

## Running

```
LLVM_BIN=/path/to/llvm/build/bin ./run.sh
```

## Steps

1. **Compile** with coverage instrumentation:

   ```
   clang --target=bpf -O2 -g -fprofile-instr-generate -fcoverage-mapping \
     -c prog.bpf.c -o prog.bpf.o
   ```

   `-g` is required: the BPF static linker and libbpf need BTF for the
   counter variables.

2. **Link** with the BPF static linker, as a multi-file program would be:

   ```
   bpftool gen object prog.o prog.bpf.o
   ```

3. **Load and attach** with libbpf, through `bpftool`. libbpf turns the
   `.bss.prf_cnts` section, which holds the counters, into an array map:

   ```
   bpftool prog loadall prog.o /sys/fs/bpf/covdemo/progs \
     pinmaps /sys/fs/bpf/covdemo/maps autoattach
   ```

4. **Run** the program in the kernel by making 10 `getpid()` calls:

   ```
   ./covdemo 10
   ```

5. **Read the counters** out of the map, then detach:

   ```
   bpftool -j map dump pinned /sys/fs/bpf/covdemo/maps/_bss_prf_cnts > counters.json
   ```

6. **Show coverage.** `bpf_profdata.py` uses each function's profile data
   record in `prog.o` (name, structural hash, number of counters, and the
   location of its counters in `.bss.prf_cnts`) to pick that function's
   counters out of the map dump, and writes a text profile:

   ```
   python3 bpf_profdata.py prog.o counters.json prog.proftext
   llvm-profdata merge -o prog.profdata prog.proftext
   llvm-cov show prog.o -instr-profile=prog.profdata
   ```

## Expected output

```
== The program's own counters (prog.bss map)
[{
        "value": {
            ".bss": [{
                    "calls": 10
                },{
                    "threes": 4
                },{
                    "others": 6
                }
            ]
        }
    }
]
== Coverage (llvm-cov show)
    1|       |// Count the getpid() calls made by processes named "covdemo", and how many
    2|       |// of them are a multiple of three.
    3|       |#define SEC(name) __attribute__((section(name), used))
    4|       |
    5|       |static long (*bpf_get_current_comm)(void *buf, unsigned int size) = (void *)16;
    6|       |
    7|       |long calls, threes, others;
    8|       |
    9|     47|static int is_demo(const char *comm) {
   10|     47|  const char name[] = "covdemo";
   11|    128|  for (int i = 0; i < sizeof(name); i++)
   12|    118|    if (comm[i] != name[i])
   13|     37|      return 0;
   14|     10|  return 1;
   15|     47|}
   16|       |
   17|       |SEC("tp/syscalls/sys_enter_getpid")
   18|     47|int count_getpid(void *ctx) {
   19|     47|  char comm[16];
   20|     47|  bpf_get_current_comm(comm, sizeof(comm));
   21|     47|  if (!is_demo(comm))
   22|     37|    return 0;
   23|     10|  long n = __sync_fetch_and_add(&calls, 1);
   24|     10|  if (n % 3 == 0)
   25|      4|    __sync_fetch_and_add(&threes, 1);
   26|      6|  else
   27|      6|    __sync_fetch_and_add(&others, 1);
   28|     10|  return 0;
   29|     47|}
   30|       |
   31|       |char LICENSE[] SEC("license") = "GPL";
```

The program's own counters give 10 calls, 4 multiples of three and 6
others, and the coverage of lines 23-27 matches them exactly.

The tracepoint fires for every process that calls `getpid()` while the
program is attached, so the count on function entry varies from run to run
(47 here). The calls from other processes are the ones counted on line 22.

---

This demo and README were written with the help of Claude Code.
