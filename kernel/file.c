//
// Support functions for system calls that involve file descriptors.
//

#include "types.h"
#include "riscv.h"
#include "defs.h"
#include "param.h"
#include "fs.h"
#include "spinlock.h"
#include "sleeplock.h"
#include "file.h"
#include "stat.h"
#include "proc.h"
#include "sysinfo.h"

struct devsw devsw[NDEV];
struct {
  struct spinlock lock;
  struct file file[NFILE];
} ftable;

void
fileinit(void)
{
  initlock(&ftable.lock, "ftable");
}

// Allocate a file structure.
struct file*
filealloc(void)
{
  struct file *f;

  acquire(&ftable.lock);
  for(f = ftable.file; f < ftable.file + NFILE; f++){
    if(f->ref == 0){
      f->ref = 1;
      f->type = FD_NONE;
      f->readable = f->writable = 0;
      release(&ftable.lock);
      return f;
    }
  }
  release(&ftable.lock);
  return 0;
}

// Increment ref count for file f.
struct file*
filedup(struct file *f)
{
  acquire(&ftable.lock);
  if(f->ref < 1)
    panic("filedup");
  f->ref++;
  release(&ftable.lock);
  return f;
}

// Drop one reference while holding ftable.lock. Destruction can sleep, so
// save the final object and clean it up only AFTER releasing the spinlock.
static int
filedrop(struct file *f, struct file *last)
{
  if(f->ref < 1)
    panic("fileclose");
  if(--f->ref > 0)
    return 0;
  *last = *f;
  f->type = FD_NONE;
  f->readable = f->writable = 0;
  return 1;
}

static void
filecleanup(struct file *f)
{
  if(f->type == FD_PIPE){
    pipeclose(f->pipe, f->writable);
  } else if(f->type == FD_INODE || f->type == FD_DEVICE){
    begin_op();
    iput(f->ip);
    end_op();
  }
}

// Close file f.  (Decrement ref count, close when reaches 0.)
void
fileclose(struct file *f)
{
  struct file last;
  acquire(&ftable.lock);
  int final = filedrop(f, &last);
  release(&ftable.lock);
  if(final)
    filecleanup(&last);
}

// Publish the metadata sysinfo reads under the same lock used by its reader.
// The caller sets ip/pipe/offset before publishing the file in ofile[].
void
fileinitinfo(struct file *f, int type, int readable, int writable)
{
  acquire(&ftable.lock);
  f->type = type;
  f->readable = readable;
  f->writable = writable;
  release(&ftable.lock);
}

// Install an existing reference; caller owns it again if no fd is available.
// Every write to ofile[] is protected by ftable.lock.
int
fdalloc(struct file *f)
{
  struct proc *p = myproc();
  acquire(&ftable.lock);
  for(int fd = 0; fd < NOFILE; fd++){
    if(p->ofile[fd] == 0){
      p->ofile[fd] = f;
      release(&ftable.lock);
      return fd;
    }
  }
  release(&ftable.lock);
  return -1;
}

// Duplicate f into a new fd: ref++ and ofile[] update happen atomically.
int
fddup(struct file *f)
{
  struct proc *p = myproc();
  acquire(&ftable.lock);
  for(int fd = 0; fd < NOFILE; fd++){
    if(p->ofile[fd] == 0){
      f->ref++;
      p->ofile[fd] = f;
      release(&ftable.lock);
      return fd;
    }
  }
  release(&ftable.lock);
  return -1;
}

// Remove fd from the current process and drop its reference.
void
fdclose(int fd)
{
  struct proc *p = myproc();
  struct file last;
  acquire(&ftable.lock);
  struct file *f = p->ofile[fd];
  if(f == 0)
    panic("fdclose");
  p->ofile[fd] = 0;
  int final = filedrop(f, &last);
  release(&ftable.lock);
  if(final)
    filecleanup(&last);
}

// fork(): copy all open fds of parent into child under ftable.lock.
void
fileinherit(struct proc *parent, struct proc *child)
{
  acquire(&ftable.lock);
  for(int fd = 0; fd < NOFILE; fd++){
    struct file *f = parent->ofile[fd];
    if(f){
      f->ref++;
      child->ofile[fd] = f;
    }
  }
  release(&ftable.lock);
}

// Get metadata about file f.
// addr is a user virtual address, pointing to a struct stat.
int
filestat(struct file *f, uint64 addr)
{
  struct proc *p = myproc();
  struct stat st;
  
  if(f->type == FD_INODE || f->type == FD_DEVICE){
    ilock(f->ip);
    stati(f->ip, &st);
    iunlock(f->ip);
    if(copyout(p->pagetable, addr, (char *)&st, sizeof(st)) < 0)
      return -1;
    return 0;
  }
  return -1;
}

// Read from file f.
// addr is a user virtual address.
int
fileread(struct file *f, uint64 addr, int n)
{
  int r = 0;

  if(f->readable == 0)
    return -1;

  if(f->type == FD_PIPE){
    r = piperead(f->pipe, addr, n);
  } else if(f->type == FD_DEVICE){
    if(f->major < 0 || f->major >= NDEV || !devsw[f->major].read)
      return -1;
    r = devsw[f->major].read(1, addr, n);
  } else if(f->type == FD_INODE){
    ilock(f->ip);
    if((r = readi(f->ip, 1, addr, f->off, n)) > 0)
      f->off += r;
    iunlock(f->ip);
  } else {
    panic("fileread");
  }

  return r;
}

// Write to file f.
// addr is a user virtual address.
int
filewrite(struct file *f, uint64 addr, int n)
{
  int r, ret = 0;

  if(f->writable == 0)
    return -1;

  if(f->type == FD_PIPE){
    ret = pipewrite(f->pipe, addr, n);
  } else if(f->type == FD_DEVICE){
    if(f->major < 0 || f->major >= NDEV || !devsw[f->major].write)
      return -1;
    ret = devsw[f->major].write(1, addr, n);
  } else if(f->type == FD_INODE){
    // write a few blocks at a time to avoid exceeding
    // the maximum log transaction size, including
    // i-node, indirect block, allocation blocks,
    // and 2 blocks of slop for non-aligned writes.
    // this really belongs lower down, since writei()
    // might be writing a device like the console.
    int max = ((MAXOPBLOCKS-1-1-2) / 2) * BSIZE;
    int i = 0;
    while(i < n){
      int n1 = n - i;
      if(n1 > max)
        n1 = max;

      begin_op();
      ilock(f->ip);
      if ((r = writei(f->ip, 1, addr + i, f->off, n1)) > 0)
        f->off += r;
      iunlock(f->ip);
      end_op();

      if(r != n1){
        // error from writei
        break;
      }
      i += r;
    }
    ret = (i == n ? n : -1);
  } else {
    panic("filewrite");
  }

  return ret;
}


// Caller holds wait_lock and every proc lock, in array order. ftable.lock
// also protects every write to ofile[], so metadata and fd/PID mappings
// below describe the same instant.
void
get_fileinfo(struct sysinfo *info, struct proc *table)
{
  int positions[NFILE];
  for(int i = 0; i < NFILE; i++)
    positions[i] = -1;

  acquire(&ftable.lock);
  for(int i = 0; i < NFILE; i++){
    struct file *f = &ftable.file[i];
    if(f->ref == 0)
      continue;
    positions[i] = info->nopenfiles;
    struct fileinfo *fi = &info->files[info->nopenfiles++];
    fi->ftable_idx = i;
    fi->type = f->type;
    fi->readable = f->readable;
    fi->writable = f->writable;
    fi->ref = f->ref;
  }

  int n = 0;
  for(int i = 0; i < NPROC; i++){
    struct proc *p = &table[i];
    if(p->state == UNUSED)
      continue;
    struct procinfo *pi = &info->procs[n++];
    for(int fd = 0; fd < NOFILE; fd++){
      struct file *f = p->ofile[fd];
      if(f == 0)
        continue;
      int idx = f - ftable.file;
      int pos = positions[idx];
      if(pos < 0)
        panic("sysinfo file");
      pi->fds[pi->nfiles] = fd;
      pi->ftable_idx[pi->nfiles++] = idx;
      struct fileinfo *fi = &info->files[pos];
      // Processes are visited once; duplicate fds of this process append
      // no second PID. Earlier processes always have different PIDs.
      if(fi->npids == 0 || fi->pids[fi->npids - 1] != p->pid)
        fi->pids[fi->npids++] = p->pid;
    }
  }
  release(&ftable.lock);
}
