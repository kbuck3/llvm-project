// Count the getpid() calls made by processes named "covdemo", and how many
// of them are a multiple of three.
#define SEC(name) __attribute__((section(name), used))

static long (*bpf_get_current_comm)(void *buf, unsigned int size) = (void *)16;

long calls, threes, others;

static int is_demo(const char *comm) {
  const char name[] = "covdemo";
  for (int i = 0; i < sizeof(name); i++)
    if (comm[i] != name[i])
      return 0;
  return 1;
}

SEC("tp/syscalls/sys_enter_getpid")
int count_getpid(void *ctx) {
  char comm[16];
  bpf_get_current_comm(comm, sizeof(comm));
  if (!is_demo(comm))
    return 0;
  long n = __sync_fetch_and_add(&calls, 1);
  if (n % 3 == 0)
    __sync_fetch_and_add(&threes, 1);
  else
    __sync_fetch_and_add(&others, 1);
  return 0;
}

char LICENSE[] SEC("license") = "GPL";
