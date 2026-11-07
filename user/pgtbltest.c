#include "kernel/param.h"
#include "kernel/fcntl.h"
#include "kernel/types.h"
#include "kernel/riscv.h"
#include "kernel/sysinfo.h"
#include "user/user.h"

static struct sysinfo ginfo;
char *testname = "???";

void
err(char *why)
{
  printf("pgtbltest: %s failed: %s, pid=%d\n", testname, why, getpid());
  exit(1);
}

// =========================================================
// TEST 1: KIEM THU FREEMEM TRONG SYSINFO (EXERCISE 1)
// =========================================================
void
freemem_test(void)
{
  printf("[1] freemem_test starting\n");
  testname = "freemem_test";

  if (sysinfo(&ginfo) < 0)
    err("sysinfo failed");

  uint64 free0 = ginfo.freemem;
  if (free0 == 0 || (free0 % PGSIZE) != 0)
    err("freemem not page-aligned or zero");

  // Cap phat them 16 trang (64 KB) bang sbrk
  int npages = 16;
  char *p = sbrk(npages * PGSIZE);
  if (p == (char *)-1)
    err("sbrk alloc failed");

  if (sysinfo(&ginfo) < 0)
    err("sysinfo after sbrk(+) failed");

  if (ginfo.freemem != free0 - (uint64)npages * PGSIZE)
    err("freemem did not decrease by exact allocated bytes");

  // Thu hoi 16 trang bang sbrk am
  if (sbrk(-npages * PGSIZE) == (char *)-1)
    err("sbrk dealloc failed");

  if (sysinfo(&ginfo) < 0)
    err("sysinfo after sbrk(-) failed");

  if (ginfo.freemem != free0)
    err("freemem did not return to initial value after dealloc");

  printf("  [INFO] Current free memory: %ld bytes (%ld pages)\n",
         ginfo.freemem, ginfo.freemem / PGSIZE);
  printf("[1] freemem_test: OK\n\n");
}

// =========================================================
// TEST 2: KIEM THU VMPRINT KHI EXEC (EXERCISE 2)
// =========================================================
void
vmprint_test(void)
{
  printf("[2] vmprint_test starting\n");
  testname = "vmprint_test";

  int pid = fork();
  if (pid < 0)
    err("fork failed");

  if (pid == 0) {
    char *argv[] = { "echo", "  [INFO] Child executed via exec_vmprint successfully", 0 };
    exec_vmprint("echo", argv);
    err("exec_vmprint failed");
  }

  int status = 0;
  wait(&status);
  if (status != 0)
    err("child exec_vmprint exited with non-zero status");

  printf("[2] vmprint_test: OK\n\n");
}

// =========================================================
// TEST 3: KIEM THU PGACCESS CHUAN MIT (EXERCISE 3)
// =========================================================
void
pgaccess_test(void)
{
  char *buf;
  unsigned int abits;
  printf("[3] pgaccess_test (standard) starting\n");
  testname = "pgaccess_test";

  buf = malloc(32 * PGSIZE);
  if (buf == 0)
    err("malloc failed");

  if (pgaccess(buf, 32, &abits) < 0)
    err("pgaccess failed");

  buf[PGSIZE * 1] += 1;
  buf[PGSIZE * 2] += 1;
  buf[PGSIZE * 30] += 1;

  if (pgaccess(buf, 32, &abits) < 0)
    err("pgaccess failed");

  if (abits != ((1U << 1) | (1U << 2) | (1U << 30)))
    err("incorrect access bits set");

  free(buf);
  printf("[3] pgaccess_test: OK\n\n");
}

// =========================================================
// TEST 4: KIEM THU PGACCESS NANG CAO & BIEN (EXERCISE 3)
// =========================================================
void
pgaccess_extended_test(void)
{
  printf("[4] pgaccess_extended_test starting\n");
  testname = "pgaccess_extended_test";

  // Cap phat 64 trang lien tiep bang sbrk
  char *base = sbrk(64 * PGSIZE);
  if (base == (char *)-1)
    err("sbrk 64 pages failed");

  uint64 abits64 = 0;
  unsigned int abits32 = 0;

  // 4.1: Xoa toan bo PTE_A ban dau tren 64 trang
  if (pgaccess(base, 64, &abits64) < 0)
    err("initial pgaccess 64 failed");

  // 4.2: Goi lai ngay lap tuc ma khong truy cap -> tat ca bit phai bang 0
  abits64 = 0xffffffffffffffffULL;
  if (pgaccess(base, 64, &abits64) < 0)
    err("second pgaccess 64 failed");
  if (abits64 != 0)
    err("PTE_A was not cleared after first pgaccess");

  // 4.3: Kiem tra chi doc (read-only access) va ghi (write access)
  volatile char sink = base[PGSIZE * 0]; // Doc trang 0
  (void)sink;
  base[PGSIZE * 15] = 42;                // Ghi trang 15
  base[PGSIZE * 31] = 99;                // Ghi trang 31 (bien 32-bit)
  if (pgaccess(base, 32, &abits32) < 0)
    err("pgaccess 32 read/write failed");
  if (abits32 != ((1U << 0) | (1U << 15) | (1U << 31)))
    err("read/write access bits mismatch on 32 pages");

  // 4.4: Kiem tra TLB flush (sfence_vma): truy cap lai cung trang 15 sau khi da clear PTE_A
  base[PGSIZE * 15] += 1;
  if (pgaccess(base, 32, &abits32) < 0)
    err("pgaccess re-access failed");
  if (abits32 != (1U << 15))
    err("re-accessing page 15 was not detected (TLB not flushed?)");

  // 4.5: Kiem tra quet 64 trang (bit 0, 32, 63)
  base[PGSIZE * 0] = 1;
  base[PGSIZE * 32] = 2;
  base[PGSIZE * 63] = 3;
  if (pgaccess(base, 64, &abits64) < 0)
    err("pgaccess 64 boundary failed");
  uint64 expected64 = (1ULL << 0) | (1ULL << 32) | (1ULL << 63);
  if (abits64 != expected64)
    err("64-page bitmask mismatch");

  // 4.6: Kiem tra tham so khong hop le (phai tra ve -1, khong panic)
  if (pgaccess(base, -1, &abits32) != -1)
    err("negative len should fail");
  if (pgaccess(base, 65, &abits64) != -1)
    err("len > 64 should fail");
  if (pgaccess(base, 8, (void *)0) != -1)
    err("NULL mask should fail");
  if (pgaccess((void *)MAXVA, 1, &abits32) != -1)
    err("base == MAXVA should fail");
  if (pgaccess(base, 8, (void *)pgaccess_extended_test) != -1)
    err("readonly code address as mask should fail");

  // Thu hoi 64 trang
  if (sbrk(-64 * PGSIZE) == (char *)-1)
    err("sbrk dealloc 64 pages failed");

  printf("[4] pgaccess_extended_test: OK\n\n");
}

int
main(int argc, char *argv[])
{
  printf("==================================================\n");
  printf("   CHUONG TRINH KIEM THU PROJECT 2 (PGTBLTEST)    \n");
  printf("==================================================\n\n");

  freemem_test();
  vmprint_test();
  pgaccess_test();
  pgaccess_extended_test();

  printf("==================================================\n");
  printf("pgtbltest: all tests succeeded\n");
  printf("==================================================\n");
  exit(0);
}

