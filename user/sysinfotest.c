#include "kernel/types.h"
#include "kernel/param.h"
#include "kernel/stat.h"
#include "kernel/sysinfo.h"
#include "user/user.h"
#include "kernel/fcntl.h"

// Bien toan cuc nam o vung BSS (tranh tran User Stack 4KB)
static struct sysinfo ginfo;
static struct {
  uint64 canary_before;
  struct sysinfo info;
  uint64 canary_after;
} guard;

#define ASSERT(cond, msg) \
  do { \
    if (!(cond)) { \
      printf("  [FAIL] Assertion failed: %s (line %d)\n", msg, __LINE__); \
      exit(1); \
    } \
  } while(0)

// Helper: Tim thong tin proc theo pid
static struct procinfo*
find_proc(struct sysinfo *info, int pid)
{
  for (int i = 0; i < info->nprocs; i++) {
    if (info->procs[i].pid == pid)
      return &info->procs[i];
  }
  return 0;
}

// Helper: Tim thong tin file theo ftable_idx
static struct fileinfo*
find_file(struct sysinfo *info, int ftable_idx)
{
  for (int i = 0; i < info->nopenfiles; i++) {
    if (info->files[i].ftable_idx == ftable_idx)
      return &info->files[i];
  }
  return 0;
}

// ==========================================
// NHOM 1: KIEM THU CO BAN (Tests 1 - 3)
// ==========================================

void
test1_basic_call(void)
{
  printf("[TEST 1] Goi sysinfo(&ginfo) va kiem tra trang thai...\n");
  int ret = sysinfo(&ginfo);
  ASSERT(ret == 0, "sysinfo() phai tra ve 0 khi goi thanh cong");

  for (int i = 0; i < ginfo.nprocs; i++) {
    ASSERT(ginfo.procs[i].state != 0, "state cua tien trinh khong duoc la UNUSED (0)");
    ASSERT(ginfo.procs[i].pid > 0, "pid cua tien trinh phai > 0");
  }
  printf("  [PASS] Test 1 thanh cong.\n");
}

void
test2_nprocs_and_files(void)
{
  printf("[TEST 2] Kiem tra so luong tien trinh va tap tin co ban...\n");
  sysinfo(&ginfo);
  ASSERT(ginfo.nprocs >= 3, "He thong it nhat phai co init, sh va sysinfotest");
  ASSERT(ginfo.nopenfiles >= 1, "He thong it nhat phai co thiet bi console dang mo");
  printf("  [INFO] Hien tai: %d tien trinh, %d file mo toan he thong.\n", ginfo.nprocs, ginfo.nopenfiles);
  printf("  [PASS] Test 2 thanh cong.\n");
}

void
test3_process_hierarchy(void)
{
  printf("[TEST 3] Kiem tra phah he tien trinh (init -> sh -> sysinfotest)...\n");
  sysinfo(&ginfo);

  struct procinfo *p_init = find_proc(&ginfo, 1);
  ASSERT(p_init != 0, "Phai tim thay tien trinh init (PID 1)");
  ASSERT(p_init->ppid == 0, "init phai co ppid == 0");

  int my_pid = getpid();
  struct procinfo *p_me = find_proc(&ginfo, my_pid);
  ASSERT(p_me != 0, "Phai tim thay tien trinh sysinfotest hien tai");

  struct procinfo *p_sh = find_proc(&ginfo, p_me->ppid);
  ASSERT(p_sh != 0, "Tien trinh cha phai ton tai trong he thong");
  ASSERT(p_sh->ppid == 1, "Tien trinh sh phai la con cua init (ppid == 1)");

  printf("  [INFO] Pha he: init (PID 1) -> sh (PID %d) -> sysinfotest (PID %d)\n", p_sh->pid, my_pid);
  printf("  [PASS] Test 3 thanh cong.\n");
}

// ==========================================
// NHOM 2: FILE & FILE DESCRIPTORS (Tests 4 - 8)
// ==========================================

void
test4_standard_fds(void)
{
  printf("[TEST 4] Kiem tra 3 file descriptor tieu chuan (stdin, stdout, stderr)...\n");
  sysinfo(&ginfo);
  struct procinfo *p_me = find_proc(&ginfo, getpid());
  ASSERT(p_me != 0, "Khong tim thay sysinfotest");
  ASSERT(p_me->nfiles >= 3, "Tien trinh phai co it nhat 3 fd mo");

  int has_0 = 0, has_1 = 0, has_2 = 0;
  for (int i = 0; i < p_me->nfiles; i++) {
    if (p_me->fds[i] == 0) has_0 = 1;
    if (p_me->fds[i] == 1) has_1 = 1;
    if (p_me->fds[i] == 2) has_2 = 1;
  }
  ASSERT(has_0 && has_1 && has_2, "Tien trinh phai so huu fd 0, 1, 2");

  struct fileinfo *f0 = find_file(&ginfo, p_me->ftable_idx[0]);
  ASSERT(f0 != 0, "File tuong ung voi fd 0 phai ton tai");
  ASSERT(f0->type == 3, "fd 0 phai la thiet bi console (FD_DEVICE == 3)");
  printf("  [PASS] Test 4 thanh cong.\n");
}

void
test5_open_file(void)
{
  printf("[TEST 5] Kiem tra mo file moi lam tang nopenfiles va thuoc tinh...\n");
  sysinfo(&ginfo);
  int base_files = ginfo.nopenfiles;

  int fd = open("test_f5.txt", O_CREATE | O_RDWR);
  ASSERT(fd >= 0, "open test_f5.txt that bai");

  sysinfo(&ginfo);
  ASSERT(ginfo.nopenfiles == base_files + 1, "nopenfiles phai tang dung 1 sau open()");

  struct procinfo *p_me = find_proc(&ginfo, getpid());
  int fidx = -1;
  for (int i = 0; i < p_me->nfiles; i++) {
    if (p_me->fds[i] == fd) {
      fidx = p_me->ftable_idx[i];
      break;
    }
  }
  ASSERT(fidx >= 0, "Phai tim thay ftable_idx cua file vua mo");

  struct fileinfo *fi = find_file(&ginfo, fidx);
  ASSERT(fi != 0, "Phai tim thay fileinfo tu ftable_idx");
  ASSERT(fi->ref == 1, "File moi mo phai co ref == 1");
  ASSERT(fi->readable == 1 && fi->writable == 1, "File O_RDWR phai co readable=1, writable=1");
  ASSERT(fi->type == 2, "File tren dia phai co type == FD_INODE (2)");

  close(fd);
  unlink("test_f5.txt");
  printf("  [PASS] Test 5 thanh cong.\n");
}

void
test6_close_file(void)
{
  printf("[TEST 6] Kiem tra dong file lam giam nopenfiles va thu hoi slot...\n");
  sysinfo(&ginfo);
  int base_files = ginfo.nopenfiles;

  int fd = open("test_f6.txt", O_CREATE | O_RDWR);
  ASSERT(fd >= 0, "open that bai");

  close(fd);
  unlink("test_f6.txt");

  sysinfo(&ginfo);
  ASSERT(ginfo.nopenfiles == base_files, "nopenfiles phai quay ve dung so luong ban dau sau khi close");
  printf("  [PASS] Test 6 thanh cong.\n");
}

void
test7_dup_ref(void)
{
  printf("[TEST 7] Kiem tra dup() tang ref count ma khong tang nopenfiles...\n");
  sysinfo(&ginfo);
  int base_files = ginfo.nopenfiles;

  int fd1 = open("test_f7.txt", O_CREATE | O_RDWR);
  ASSERT(fd1 >= 0, "open that bai");

  int fd2 = dup(fd1);
  ASSERT(fd2 >= 0, "dup that bai");

  sysinfo(&ginfo);
  ASSERT(ginfo.nopenfiles == base_files + 1, "dup() khong duoc tao file moi trong ftable, nopenfiles chi tang 1");

  struct procinfo *p_me = find_proc(&ginfo, getpid());
  int idx1 = -1, idx2 = -1;
  for (int i = 0; i < p_me->nfiles; i++) {
    if (p_me->fds[i] == fd1) idx1 = p_me->ftable_idx[i];
    if (p_me->fds[i] == fd2) idx2 = p_me->ftable_idx[i];
  }
  ASSERT(idx1 == idx2, "fd1 va fd2 sau dup() phai tro cung vao 1 muc ftable");

  struct fileinfo *fi = find_file(&ginfo, idx1);
  ASSERT(fi != 0 && fi->ref == 2, "File sau khi dup phai co ref count == 2");

  close(fd1);
  close(fd2);
  unlink("test_f7.txt");
  printf("  [PASS] Test 7 thanh cong.\n");
}

void
test8_fork_ref(void)
{
  printf("[TEST 8] Kiem tra fork() tang ref count cua cac file dang mo...\n");
  int fd = open("test_f8.txt", O_CREATE | O_RDWR);
  ASSERT(fd >= 0, "open that bai");

  int pid = fork();
  ASSERT(pid >= 0, "fork that bai");

  if (pid == 0) {
    sleep(10);
    close(fd);
    exit(0);
  } else {
    sleep(2); // Cho con khoi tao
    sysinfo(&ginfo);

    struct procinfo *p_me = find_proc(&ginfo, getpid());
    int fidx = -1;
    for (int i = 0; i < p_me->nfiles; i++) {
      if (p_me->fds[i] == fd) {
        fidx = p_me->ftable_idx[i];
        break;
      }
    }
    struct fileinfo *fi = find_file(&ginfo, fidx);
    ASSERT(fi != 0, "File info phai ton tai");
    ASSERT(fi->ref >= 2, "File duoc chia se giua cha va con phai co ref >= 2");

    wait(0);
    close(fd);
    unlink("test_f8.txt");
  }
  printf("  [PASS] Test 8 thanh cong.\n");
}

// ==========================================
// NHOM 3: LIEN KET CHEO & DUP DEDUPLICATION (Tests 9 - 12)
// ==========================================

void
test9_ftable_consistency(void)
{
  printf("[TEST 9] Kiem tra tinh nhat quan cua tong so fd va ref count...\n");
  sysinfo(&ginfo);

  for (int k = 0; k < ginfo.nopenfiles; k++) {
    int fidx = ginfo.files[k].ftable_idx;
    int actual_fds = 0;

    for (int p = 0; p < ginfo.nprocs; p++) {
      for (int f = 0; f < ginfo.procs[p].nfiles; f++) {
        if (ginfo.procs[p].ftable_idx[f] == fidx)
          actual_fds++;
      }
    }
    ASSERT(actual_fds == ginfo.files[k].ref, "Tong so fd tro vao file phai bang chinh xac ref count");
  }
  printf("  [PASS] Test 9 thanh cong.\n");
}

void
test10_pids_bidirectional(void)
{
  printf("[TEST 10] Kiem tra tinh nhat quan 2 chieu giua procs va files.pids[]...\n");
  sysinfo(&ginfo);

  for (int k = 0; k < ginfo.nopenfiles; k++) {
    int fidx = ginfo.files[k].ftable_idx;

    for (int m = 0; m < ginfo.files[k].npids; m++) {
      int pid = ginfo.files[k].pids[m];
      struct procinfo *pi = find_proc(&ginfo, pid);
      ASSERT(pi != 0, "PID trong files[].pids phai la tien trinh hop le");

      int has_file = 0;
      for (int f = 0; f < pi->nfiles; f++) {
        if (pi->ftable_idx[f] == fidx) {
          has_file = 1;
          break;
        }
      }
      ASSERT(has_file, "Tien trinh trong pids[] phai thuc su so huu fd tro toi file nay");
    }
  }
  printf("  [PASS] Test 10 thanh cong.\n");
}

void
test11_dup_dedup(void)
{
  printf("[TEST 11] Kiem tra khu trung lap PID trong files[].pids khi goi dup()...\n");
  int fd1 = open("test_f11.txt", O_CREATE | O_RDWR);
  ASSERT(fd1 >= 0, "open that bai");
  int fd2 = dup(fd1);
  int fd3 = dup(fd1);

  sysinfo(&ginfo);
  struct procinfo *p_me = find_proc(&ginfo, getpid());
  int fidx = -1;
  for (int i = 0; i < p_me->nfiles; i++) {
    if (p_me->fds[i] == fd1) {
      fidx = p_me->ftable_idx[i];
      break;
    }
  }
  struct fileinfo *fi = find_file(&ginfo, fidx);
  ASSERT(fi != 0, "File info phai ton tai");
  ASSERT(fi->ref == 3, "Sau 2 lan dup, ref count phai la 3");
  ASSERT(fi->npids == 1, "Du co 3 fd, nhung cung 1 tien trinh thi npids phai la 1");
  ASSERT(fi->pids[0] == getpid(), "pids[0] phai la PID cua sysinfotest");

  close(fd1);
  close(fd2);
  close(fd3);
  unlink("test_f11.txt");
  printf("  [PASS] Test 11 thanh cong.\n");
}

void
test12_fork_sharing(void)
{
  printf("[TEST 12] Kiem tra chia se file va danh sach pids[] sau khi fork()...\n");
  int fd = open("test_f12.txt", O_CREATE | O_RDWR);
  int parent_pid = getpid();

  int pid = fork();
  if (pid == 0) {
    sleep(10);
    close(fd);
    exit(0);
  } else {
    sleep(2);
    sysinfo(&ginfo);

    struct procinfo *p_me = find_proc(&ginfo, parent_pid);
    int fidx = -1;
    for (int i = 0; i < p_me->nfiles; i++) {
      if (p_me->fds[i] == fd) {
        fidx = p_me->ftable_idx[i];
        break;
      }
    }
    struct fileinfo *fi = find_file(&ginfo, fidx);
    ASSERT(fi != 0, "File phai ton tai");
    ASSERT(fi->npids == 2, "File duoc 2 tien trinh doc lap mo phai co npids == 2");

    int found_p = 0, found_c = 0;
    for (int i = 0; i < fi->npids; i++) {
      if (fi->pids[i] == parent_pid) found_p = 1;
      if (fi->pids[i] == pid) found_c = 1;
    }
    ASSERT(found_p && found_c, "pids[] phai chua ca PID cha va PID con");

    wait(0);
    close(fd);
    unlink("test_f12.txt");
  }
  printf("  [PASS] Test 12 thanh cong.\n");
}

// ==========================================
// NHOM 4: GIOI HAN BIEN (Tests 13 - 16)
// ==========================================

void
test13_nofile_limit(void)
{
  printf("[TEST 13] Kiem tra gioi han NOFILE = 16 cua tien trinh...\n");
  int fds[NOFILE];
  int count = 0;

  for (int i = 0; i < NOFILE; i++) {
    char name[16];
    name[0] = 'f'; name[1] = '0' + (i / 10); name[2] = '0' + (i % 10); name[3] = '\0';
    int fd = open(name, O_CREATE | O_RDWR);
    if (fd < 0) break;
    fds[count++] = fd;
  }

  // Thu mo them 1 file nua, phai that bai
  int extra_fd = open("extra.txt", O_CREATE | O_RDWR);
  ASSERT(extra_fd < 0, "Khi da mo du 16 fd thi lan open tiep theo phai tra ve -1");

  sysinfo(&ginfo);
  struct procinfo *p_me = find_proc(&ginfo, getpid());
  ASSERT(p_me->nfiles == NOFILE, "Tien trinh phai ghi nhan dung 16 file dang mo");

  for (int i = 0; i < count; i++) {
    close(fds[i]);
    char name[16];
    name[0] = 'f'; name[1] = '0' + (i / 10); name[2] = '0' + (i % 10); name[3] = '\0';
    unlink(name);
  }
  printf("  [PASS] Test 13 thanh cong.\n");
}

void
test14_nfile_tracking(void)
{
  printf("[TEST 14] Kiem tra theo doi dong thoi nhieu file mo trong he thong...\n");
  sysinfo(&ginfo);
  int base_files = ginfo.nopenfiles;

  enum { NUM_F = 8 };
  int fds[NUM_F];
  for (int i = 0; i < NUM_F; i++) {
    char name[16];
    name[0] = 't'; name[1] = '0' + i; name[2] = '\0';
    fds[i] = open(name, O_CREATE | O_RDWR);
    ASSERT(fds[i] >= 0, "open file trong mang that bai");
  }

  sysinfo(&ginfo);
  ASSERT(ginfo.nopenfiles == base_files + NUM_F, "nopenfiles phai tang dung bang so file mo them");

  for (int i = 0; i < NUM_F; i++) {
    close(fds[i]);
    char name[16];
    name[0] = 't'; name[1] = '0' + i; name[2] = '\0';
    unlink(name);
  }
  printf("  [PASS] Test 14 thanh cong.\n");
}

void
test15_nproc_tracking(void)
{
  printf("[TEST 15] Kiem tra theo doi su gia tang cua so luong tien trinh...\n");
  sysinfo(&ginfo);
  int base_procs = ginfo.nprocs;

  enum { N_CHILDREN = 4 };
  int pids[N_CHILDREN];
  for (int i = 0; i < N_CHILDREN; i++) {
    pids[i] = fork();
    if (pids[i] == 0) {
      sleep(10);
      exit(0);
    }
  }

  sleep(2);
  sysinfo(&ginfo);
  ASSERT(ginfo.nprocs >= base_procs + N_CHILDREN, "nprocs phai tang them it nhat 4 tien trinh con");

  for (int i = 0; i < N_CHILDREN; i++) {
    wait(0);
  }
  printf("  [PASS] Test 15 thanh cong.\n");
}

void
test16_cleanup_on_exit(void)
{
  printf("[TEST 16] Kiem tra don dep tien trinh sau khi thoat va wait()...\n");
  sysinfo(&ginfo);
  int base_procs = ginfo.nprocs;

  int pid = fork();
  if (pid == 0) {
    exit(0);
  }
  wait(0);

  sysinfo(&ginfo);
  ASSERT(ginfo.nprocs == base_procs, "Sau khi con thoat va cha wait, nprocs phai giam ve dung ban dau");
  printf("  [PASS] Test 16 thanh cong.\n");
}

// ==========================================
// NHOM 5: AN TOAN BO NHO (Tests 17 - 18)
// ==========================================

void
test17_bad_address(void)
{
  printf("[TEST 17] Kiem tra co che xu ly dia chi ao loi (NULL, Bad VA)...\n");
  int r1 = sysinfo((struct sysinfo *)0);
  ASSERT(r1 == -1, "sysinfo(NULL) phai tra ve -1");

  int r2 = sysinfo((struct sysinfo *)0xffffffffffffffffULL);
  ASSERT(r2 == -1, "sysinfo(bad address) phai tra ve -1");

  printf("  [PASS] Test 17 thanh cong.\n");
}

void
test18_canary_guard(void)
{
  printf("[TEST 18] Kiem tra Canary Buffer Guard chong ghi de bo nho...\n");
  guard.canary_before = 0xCAFEBABE12345678ULL;
  guard.canary_after  = 0xDEADBEEF87654321ULL;

  int ret = sysinfo(&guard.info);
  ASSERT(ret == 0, "sysinfo() phai thanh cong voi guard.info");

  ASSERT(guard.canary_before == 0xCAFEBABE12345678ULL, "canary_before bi ghi de (Buffer Underflow)!");
  ASSERT(guard.canary_after  == 0xDEADBEEF87654321ULL, "canary_after bi ghi de (Buffer Overflow)!");

  printf("  [PASS] Test 18 thanh cong: Kernel chi ghi dung kich thuoc struct sysinfo.\n");
}

// ==========================================
// NHOM 6: DONG THOI & HOI QUY (Tests 19 - 20)
// ==========================================

void
test19_stress_concurrency(void)
{
  printf("[TEST 19] Stress test: 3 tien trinh con chay dong thoi kem sysinfo()...\n");
  enum { N_WORKERS = 3 };
  int pids[N_WORKERS];

  for (int i = 0; i < N_WORKERS; i++) {
    pids[i] = fork();
    if (pids[i] == 0) {
      for (int k = 0; k < 20; k++) {
        int fd = open("stress.tmp", O_CREATE | O_RDWR);
        if (fd >= 0) {
          int d = dup(fd);
          close(d);
          close(fd);
        }
        sleep(1);
      }
      exit(0);
    }
  }

  // Tien trinh cha lien tuc goi sysinfo
  for (int round = 0; round < 15; round++) {
    int r = sysinfo(&ginfo);
    ASSERT(r == 0, "sysinfo khong duoc loi trong qua trinh stress dong thoi");
    sleep(1);
  }

  for (int i = 0; i < N_WORKERS; i++) {
    wait(0);
  }
  unlink("stress.tmp");

  struct procinfo *p_me = find_proc(&ginfo, getpid());
  ASSERT(p_me != 0, "Phai tim thay tien trinh test");
  ASSERT(p_me->sched_count > 0, "sched_count cua tien trinh phai > 0 va tang theo thoi gian");
  printf("  [INFO] Tien trinh test duoc lap lich %ld lan.\n", p_me->sched_count);
  printf("  [PASS] Test 19 thanh cong.\n");
}

void
test20_regression_syscalls(void)
{
  printf("[TEST 20] Kiem tra hoi quy: cac syscalls khac hoat dong song song voi sysinfo...\n");
  int p[2];
  ASSERT(pipe(p) == 0, "pipe that bai");

  char buf[8] = "hello";
  write(p[1], buf, 5);

  char out[8] = {0};
  read(p[0], out, 5);
  ASSERT(strcmp(buf, out) == 0, "pipe read/write bi sai du lieu");

  close(p[0]);
  close(p[1]);

  int r = sysinfo(&ginfo);
  ASSERT(r == 0, "sysinfo van hoat dong hoan hao sau cac syscalls");

  printf("  [PASS] Test 20 thanh cong.\n");
}

// ==========================================
// HAM MAIN
// ==========================================

int
main(int argc, char *argv[])
{
  printf("\n======================================================================\n");
  printf("     CHUONG TRINH KIEM THU TOAN DIEN SYSTEM CALL SYSINFO (PROJECT 1)  \n");
  printf("======================================================================\n\n");

  test1_basic_call();
  test2_nprocs_and_files();
  test3_process_hierarchy();

  test4_standard_fds();
  test5_open_file();
  test6_close_file();
  test7_dup_ref();
  test8_fork_ref();

  test9_ftable_consistency();
  test10_pids_bidirectional();
  test11_dup_dedup();
  test12_fork_sharing();

  test13_nofile_limit();
  test14_nfile_tracking();
  test15_nproc_tracking();
  test16_cleanup_on_exit();

  test17_bad_address();
  test18_canary_guard();

  test19_stress_concurrency();
  test20_regression_syscalls();

  printf("\n======================================================================\n");
  printf("  [KET QUA] XUAT SAC! TOAN BO 20/20 TEST CASES DEU DAT TRANG THAI PASS \n");
  printf("======================================================================\n\n");
  exit(0);
}
