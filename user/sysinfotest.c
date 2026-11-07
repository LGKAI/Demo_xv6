#include "kernel/types.h"
#include "kernel/param.h"
#include "kernel/riscv.h"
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

// Validate a snapshot even while processes are changing files or exiting.
// ref may exceed the fd count while a kernel-owned reference is being
// prepared for open/pipe. Every installed fd and every PID must still agree.
static void
check_snapshot(struct sysinfo *info)
{
  ASSERT(info->freemem > 0 && (info->freemem % PGSIZE) == 0, "freemem invalid");
  ASSERT(info->nprocs >= 1 && info->nprocs <= NPROC, "nprocs out of range");
  ASSERT(info->nopenfiles >= 1 && info->nopenfiles <= NFILE, "nopenfiles out of range");
  for(int p = 0; p < info->nprocs; p++){
    struct procinfo *pi = &info->procs[p];
    ASSERT(pi->pid > 0 && pi->state >= 1 && pi->state <= 5, "invalid pid/state");
    ASSERT(pi->nfiles >= 0 && pi->nfiles <= NOFILE, "nfiles out of range");
    ASSERT(pi->sched_count > 0 || pi->state == 1 || pi->state == 3,
           "a running/sleeping/zombie process must have been scheduled");
    for(int q = 0; q < p; q++)
      ASSERT(pi->pid != info->procs[q].pid, "duplicate process pid");
    if(pi->ppid)
      ASSERT(find_proc(info, pi->ppid) != 0, "parent missing from snapshot");
    for(int f = 0; f < pi->nfiles; f++){
      ASSERT(pi->fds[f] >= 0 && pi->fds[f] < NOFILE, "fd out of range");
      if(f)
        ASSERT(pi->fds[f] > pi->fds[f-1], "duplicate or unsorted fd");
      ASSERT(find_file(info, pi->ftable_idx[f]) != 0, "fd points to missing file");
    }
  }
  for(int k = 0; k < info->nopenfiles; k++){
    struct fileinfo *fi = &info->files[k];
    ASSERT(fi->ftable_idx >= 0 && fi->ftable_idx < NFILE, "file index out of range");
    ASSERT(fi->type >= 0 && fi->type <= 3, "invalid file type");
    ASSERT(fi->readable == 0 || fi->readable == 1, "invalid read mode");
    ASSERT(fi->writable == 0 || fi->writable == 1, "invalid write mode");
    ASSERT(fi->ref > 0 && fi->npids >= 0 && fi->npids <= NPROC, "invalid ref/npids");
    for(int j = 0; j < k; j++)
      ASSERT(fi->ftable_idx != info->files[j].ftable_idx, "duplicate file index");
    int fds = 0, owners = 0;
    for(int p = 0; p < info->nprocs; p++){
      struct procinfo *pi = &info->procs[p];
      int owns = 0, listed = 0;
      for(int f = 0; f < pi->nfiles; f++)
        if(pi->ftable_idx[f] == fi->ftable_idx){ fds++; owns = 1; }
      for(int j = 0; j < fi->npids; j++)
        if(fi->pids[j] == pi->pid) listed++;
      ASSERT(listed == owns, "fd/PID mapping inconsistent or duplicate PID");
      owners += owns;
    }
    ASSERT(owners == fi->npids, "file lists a nonexistent owner");
    ASSERT(fds <= fi->ref, "fd count exceeds reference count");
  }
}

static struct fileinfo*
file_for_fd(struct sysinfo *info, int fd)
{
  struct procinfo *pi = find_proc(info, getpid());
  ASSERT(pi != 0, "current process missing");
  for(int i = 0; i < pi->nfiles; i++)
    if(pi->fds[i] == fd)
      return find_file(info, pi->ftable_idx[i]);
  return 0;
}

static void
dump_snapshot(struct sysinfo *info)
{
  printf("  SNAPSHOT freemem=%ld files=%d procs=%d\n", info->freemem, info->nopenfiles, info->nprocs);
  for(int k = 0; k < info->nopenfiles; k++){
    struct fileinfo *f = &info->files[k];
    printf("    file[%d] type=%d mode=%d/%d ref=%d pids:",
           f->ftable_idx, f->type, f->readable, f->writable, f->ref);
    for(int j = 0; j < f->npids; j++) printf(" %d", f->pids[j]);
    printf("\n");
  }
  for(int p = 0; p < info->nprocs; p++){
    struct procinfo *pi = &info->procs[p];
    printf("    pid=%d state=%d ppid=%d scheduled=%ld fds:",
           pi->pid, pi->state, pi->ppid, pi->sched_count);
    for(int f = 0; f < pi->nfiles; f++)
      printf(" %d->file[%d]", pi->fds[f], pi->ftable_idx[f]);
    printf("\n");
  }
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
  char failed[4] = {'f', '0' + count / 10, '0' + count % 10, 0};
  unlink(failed);
  unlink("extra.txt");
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
    check_snapshot(&ginfo);
    sleep(1);
  }

  for (int i = 0; i < N_WORKERS; i++) {
    wait(0);
  }
  unlink("stress.tmp");

  struct procinfo *p_me = find_proc(&ginfo, getpid());
  ASSERT(p_me != 0, "Phai tim thay tien trinh test");
  uint64 before = p_me->sched_count;
  sleep(2);
  ASSERT(sysinfo(&ginfo) == 0, "sysinfo after sleep failed");
  p_me = find_proc(&ginfo, getpid());
  ASSERT(p_me && p_me->sched_count > before, "sched_count must increase after sleep");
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

// Additional regression tests for the bugs found during review.
void
test21_parallel_sysinfo(void)
{
  printf("[TEST 21] Four processes call sysinfo concurrently...\n");
  int gate[2];
  ASSERT(pipe(gate) == 0, "create start gate");
  for(int w = 0; w < 4; w++){
    int pid = fork();
    ASSERT(pid >= 0, "fork worker");
    if(pid == 0){
      char token;
      close(gate[1]);
      ASSERT(read(gate[0], &token, 1) == 1, "start worker");
      close(gate[0]);
      for(int r = 0; r < 300; r++){
        ASSERT(sysinfo(&ginfo) == 0, "parallel sysinfo");
        check_snapshot(&ginfo);
      }
      exit(0);
    }
  }
  close(gate[0]);
  ASSERT(write(gate[1], "go!!", 4) == 4, "release workers");
  close(gate[1]);
  for(int w = 0; w < 4; w++){
    int status;
    ASSERT(wait(&status) > 0 && status == 0, "parallel worker failed");
  }
  printf("  [PASS] Test 21 thanh cong: 1200 concurrent snapshots checked.\n");
}

void
test22_parallel_file_changes(void)
{
  printf("[TEST 22] Concurrent sysinfo with open/dup/pipe/close...\n");
  for(int w = 0; w < 3; w++){
    int pid = fork();
    ASSERT(pid >= 0, "fork churn worker");
    if(pid == 0){
      for(int r = 0; r < 25; r++){
        int fd = open("churn.tmp", O_CREATE | O_RDWR);
        ASSERT(fd >= 0, "churn open");
        int d = dup(fd), pp[2];
        ASSERT(d >= 0 && pipe(pp) == 0, "churn dup/pipe");
        ASSERT(sysinfo(&ginfo) == 0, "churn snapshot");
        check_snapshot(&ginfo);
        close(d); close(fd); close(pp[0]); close(pp[1]);
        sleep(1);
      }
      exit(0);
    }
  }
  for(int r = 0; r < 60; r++){
    ASSERT(sysinfo(&ginfo) == 0, "parent churn snapshot");
    check_snapshot(&ginfo);
    sleep(1);
  }
  for(int w = 0; w < 3; w++){
    int status;
    ASSERT(wait(&status) > 0 && status == 0, "churn worker failed");
  }
  unlink("churn.tmp");
  printf("  [PASS] Test 22 thanh cong.\n");
}

void
test23_modes_and_pipe(void)
{
  printf("[TEST 23] File read/write modes, pipe endpoints, snapshot listing...\n");
  int rw = open("modes.tmp", O_CREATE | O_RDWR);
  int ro = open("modes.tmp", O_RDONLY);
  int wo = open("modes.tmp", O_WRONLY);
  int pp[2];
  ASSERT(rw >= 0 && ro >= 0 && wo >= 0 && pipe(pp) == 0, "prepare modes");
  ASSERT(sysinfo(&ginfo) == 0, "mode snapshot");
  check_snapshot(&ginfo);
  struct fileinfo *f = file_for_fd(&ginfo, ro);
  ASSERT(f && f->type == 2 && f->readable == 1 && f->writable == 0, "O_RDONLY");
  f = file_for_fd(&ginfo, wo);
  ASSERT(f && f->type == 2 && f->readable == 0 && f->writable == 1, "O_WRONLY");
  f = file_for_fd(&ginfo, rw);
  ASSERT(f && f->type == 2 && f->readable == 1 && f->writable == 1, "O_RDWR");
  f = file_for_fd(&ginfo, pp[0]);
  ASSERT(f && f->type == 1 && f->readable == 1 && f->writable == 0, "pipe reader");
  f = file_for_fd(&ginfo, pp[1]);
  ASSERT(f && f->type == 1 && f->readable == 0 && f->writable == 1, "pipe writer");
  dump_snapshot(&ginfo);
  close(rw); close(ro); close(wo); close(pp[0]); close(pp[1]);
  unlink("modes.tmp");
  printf("  [PASS] Test 23 thanh cong.\n");
}

void
test24_zombie(void)
{
  printf("[TEST 24] Zombie remains visible until wait...\n");
  int pid = fork();
  ASSERT(pid >= 0, "fork zombie");
  if(pid == 0) exit(37);
  int found = 0;
  for(int r = 0; r < 100; r++){
    ASSERT(sysinfo(&ginfo) == 0, "zombie snapshot");
    check_snapshot(&ginfo);
    struct procinfo *pi = find_proc(&ginfo, pid);
    ASSERT(pi != 0, "child exists before wait");
    if(pi->state == 5){
      ASSERT(pi->ppid == getpid() && pi->nfiles == 0, "zombie parent/files");
      found = 1;
      break;
    }
    sleep(1);
  }
  ASSERT(found, "child reached ZOMBIE");
  int status;
  ASSERT(wait(&status) == pid && status == 37, "reap child");
  ASSERT(sysinfo(&ginfo) == 0, "snapshot after wait");
  ASSERT(find_proc(&ginfo, pid) == 0, "reaped child must disappear");
  printf("  [PASS] Test 24 thanh cong.\n");
}

void
test25_invalid_buffer_recovery(void)
{
  printf("[TEST 25] Readonly/unmapped/short output buffer and lock recovery...\n");
  ASSERT(sysinfo((struct sysinfo *)(uint64)test25_invalid_buffer_recovery) == -1, "readonly code page");
  ASSERT(sysinfo((struct sysinfo *)MAXVA) == -1, "MAXVA");
  char *buf = sbrk(PGSIZE);
  ASSERT(buf != (char *)-1, "allocate short buffer");
  ASSERT(sysinfo((struct sysinfo *)(buf + PGSIZE - 16)) == -1, "buffer crosses unmapped page");
  ASSERT(sbrk(-PGSIZE) != (char *)-1, "release short buffer");
  ASSERT(sysinfo(&ginfo) == 0, "failed copyout must release sysinfo lock");
  check_snapshot(&ginfo);
  printf("  [PASS] Test 25 thanh cong.\n");
}

void
test26_pipe_failure_cleanup(void)
{
  printf("[TEST 26] Failed pipe must not leak files or descriptors...\n");
  ASSERT(sysinfo(&ginfo) == 0, "baseline");
  int basefiles = ginfo.nopenfiles;
  int basefds = find_proc(&ginfo, getpid())->nfiles;
  ASSERT(pipe((int *)-1) == -1, "pipe invalid address");
  ASSERT(sysinfo(&ginfo) == 0, "after failed pipe copyout");
  ASSERT(ginfo.nopenfiles == basefiles, "failed pipe leaked file slots");
  ASSERT(find_proc(&ginfo, getpid())->nfiles == basefds, "failed pipe leaked fds");
  int fds[NOFILE], n = 0;
  while(n < NOFILE - basefds - 1){
    fds[n] = dup(0);
    ASSERT(fds[n] >= 0, "fill fd table");
    n++;
  }
  int pp[2];
  ASSERT(pipe(pp) == -1, "pipe needs two free descriptors");
  ASSERT(sysinfo(&ginfo) == 0, "after partial pipe allocation");
  check_snapshot(&ginfo);
  ASSERT(ginfo.nopenfiles == basefiles, "partial pipe leaked file slots");
  ASSERT(find_proc(&ginfo, getpid())->nfiles == NOFILE - 1, "partial pipe leaked fd");
  while(n) close(fds[--n]);
  printf("  [PASS] Test 26 thanh cong.\n");
}

void
test27_reparent(void)
{
  printf("[TEST 27] Orphan is adopted by init with correct ppid...\n");
  int result[2], gate[2];
  ASSERT(pipe(result) == 0 && pipe(gate) == 0, "reparent pipes");
  int child = fork();
  ASSERT(child >= 0, "fork intermediate parent");
  if(child == 0){
    int grandchild = fork();
    ASSERT(grandchild >= 0, "fork orphan");
    if(grandchild != 0) exit(0);
    close(result[0]); close(gate[1]);
    int pid = getpid();
    ASSERT(write(result[1], &pid, sizeof(pid)) == sizeof(pid), "send orphan pid");
    char token;
    ASSERT(read(gate[0], &token, 1) == 1, "await parent exit");
    ASSERT(sysinfo(&ginfo) == 0, "orphan snapshot");
    check_snapshot(&ginfo);
    struct procinfo *pi = find_proc(&ginfo, pid);
    int ok = pi && pi->ppid == 1;
    ASSERT(write(result[1], &ok, sizeof(ok)) == sizeof(ok), "send adoption result");
    close(result[1]); close(gate[0]);
    exit(ok ? 0 : 1);
  }
  close(result[1]); close(gate[0]);
  int pid, ok = 0, status;
  ASSERT(read(result[0], &pid, sizeof(pid)) == sizeof(pid), "read orphan pid");
  ASSERT(wait(&status) == child && status == 0, "wait intermediate parent");
  ASSERT(write(gate[1], "!", 1) == 1, "release orphan");
  ASSERT(read(result[0], &ok, sizeof(ok)) == sizeof(ok) && ok, "orphan ppid must equal 1");
  close(result[0]); close(gate[1]);
  printf("  [PASS] Test 27 thanh cong.\n");
}

void
test28_freemem(void)
{
  printf("[TEST 28] Kiem tra freemem trong sysinfo (Project 2)...\n");
  ASSERT(sysinfo(&ginfo) == 0, "baseline freemem");
  uint64 base_free = ginfo.freemem;
  ASSERT(base_free > 0 && (base_free % PGSIZE) == 0, "freemem page aligned");

  int npages = 8;
  char *mem = sbrk(npages * PGSIZE);
  ASSERT(mem != (char *)-1, "sbrk allocate 8 pages");
  ASSERT(sysinfo(&ginfo) == 0, "sysinfo after sbrk(+)");
  ASSERT(ginfo.freemem == base_free - (uint64)npages * PGSIZE, "freemem must decrease by 8 pages");

  ASSERT(sbrk(-npages * PGSIZE) != (char *)-1, "sbrk deallocate 8 pages");
  ASSERT(sysinfo(&ginfo) == 0, "sysinfo after sbrk(-)");
  ASSERT(ginfo.freemem == base_free, "freemem must return to base_free");

  printf("  [INFO] Bo nho vat ly con trong: %ld bytes (%ld trang).\n",
         ginfo.freemem, ginfo.freemem / PGSIZE);
  printf("  [PASS] Test 28 thanh cong.\n");
}

// ==========================================
// HAM MAIN
// ==========================================

int
main(int argc, char *argv[])
{
  printf("\n======================================================================\n");
  printf("     CHUONG TRINH KIEM THU TOAN DIEN SYSTEM CALL SYSINFO (PROJECT 1&2)\n");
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
  test21_parallel_sysinfo();
  test22_parallel_file_changes();
  test23_modes_and_pipe();
  test24_zombie();
  test25_invalid_buffer_recovery();
  test26_pipe_failure_cleanup();
  test27_reparent();
  test28_freemem();

  printf("\n======================================================================\n");
  printf("  [KET QUA] XUAT SAC! TOAN BO 28/28 TEST CASES DEU DAT TRANG THAI PASS \n");
  printf("======================================================================\n\n");
  exit(0);
}
