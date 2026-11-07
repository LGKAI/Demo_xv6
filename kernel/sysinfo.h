#ifndef _SYSINFO_H_
#define _SYSINFO_H_

#ifndef NPROC
#define NPROC 64
#endif
#ifndef NOFILE
#define NOFILE 16
#endif
#ifndef NFILE
#define NFILE 100
#endif

struct fileinfo {
  int ftable_idx;             // Chi so file trong bang ftable.file[0..99]
  int type;                   // Loai file: FD_NONE(0), FD_PIPE(1), FD_INODE(2), FD_DEVICE(3)
  char readable;              // Quyen doc (1: co, 0: khong)
  char writable;              // Quyen ghi (1: co, 0: khong)
  int ref;                    // So luong tham chieu hien tai (f->ref)
  int npids;                  // So luong tien trinh tham chieu file nay
  int pids[NPROC];            // Danh sach PID cua cac tien trinh mo file nay
};

struct procinfo {
  int pid;                    // PID cua tien trinh
  int state;                  // Trang thai cua tien trinh (SLEEPING, RUNNABLE, ...)
  int ppid;                   // PID cua tien trinh cha
  uint64 sched_count;         // Tong so lan duoc bo lap lich chon chay
  int nfiles;                 // So luong file descriptor tien trinh dang mo
  int fds[NOFILE];            // Danh sach chi so fd dang mo (0..15)
  int ftable_idx[NOFILE];     // Vi tri tuong ung trong ftable.file[]
};

struct sysinfo {
  uint64 freemem;               // Tong so byte bo nho vat ly con trong
  int nopenfiles;               // Tong so file dang mo tren toan he thong
  struct fileinfo files[NFILE]; // Danh sach chi tiet cac file dang mo
  int nprocs;                   // Tong so tien trinh co state != UNUSED
  struct procinfo procs[NPROC]; // Danh sach chi tiet cac tien trinh
};

#endif
