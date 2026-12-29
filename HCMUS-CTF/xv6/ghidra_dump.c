
// Function: entry

void entry(void)

{
  start();
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: timerinit

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void timerinit(void)

{
                    /* Unresolved local var: uint64 x@[???] */
  mie = mie | 0x20;
                    /* Unresolved local var: uint64 x@[???] */
  DAT_csreg_030a = DAT_csreg_030a | 0x8000000000000000;
                    /* Unresolved local var: uint64 x@[???] */
  mcounteren = mcounteren | 2;
                    /* Unresolved local var: uint64 x@[???] */
  _DAT_csreg_014d = time + 1000000;
  return;
}


// Function: start

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void start(void)

{
                    /* Unresolved local var: ulong x@[???]
                       Unresolved local var: int id@[DW_OP_reg15(a5)] */
                    /* Unresolved local var: uint64 x@[???] */
  mstatus = mstatus & 0xffffffffffffe7ff | 0x800;
  mepc = main;
  satp = 0;
  _medeleg = 0xffff;
  _mideleg = 0xffff;
                    /* Unresolved local var: uint64 x@[???] */
  stvec = stvec | 0x220;
  _pmpaddr0 = 0x3fffffffffffff;
  _pmpcfg0 = 0xf;
  timerinit();
                    /* Unresolved local var: uint64 x@[???] */
  tp = (long)(int)mhartid;
  return;
}


// Function: consolewrite

int consolewrite(int user_src,uint64 src,int n)

{
  long lVar1;
  uint uVar2;
  int n_00;
  char acStack_80 [40];
  
                    /* Unresolved local var: char[32] buf@[???]
                       Unresolved local var: int i@[???] */
  if ((ulong)(uint)n == 0) {
    lVar1 = 0;
  }
  else {
    lVar1 = 0;
                    /* Unresolved local var: int nn@[???] */
    do {
      n_00 = n - (int)lVar1;
      if (0x20 < n_00) {
        n_00 = 0x20;
      }
      uVar2 = either_copyin(acStack_80,user_src,lVar1 + src,(long)n_00);
      if ((ulong)uVar2 == 0xffffffffffffffff) break;
      uartwrite(acStack_80,n_00);
      lVar1 = (long)(n_00 + (int)lVar1);
    } while (lVar1 < (long)(ulong)(uint)n);
  }
  return (int)lVar1;
}


// Function: consoleread

int consoleread(int user_dst,uint64 dst,int n)

{
  char cVar1;
  int iVar2;
  uint uVar3;
  proc *p;
  ulong uVar4;
  ulong uVar5;
  char local_51 [17];
  
                    /* Unresolved local var: uint target@[???]
                       Unresolved local var: int c@[???]
                       Unresolved local var: char cbuf@[???] */
  uVar5 = (ulong)(uint)n;
  acquire(&cons.lock);
  while (0 < (long)uVar5) {
    uVar4 = (ulong)(int)cons.r;
    if ((long)(int)cons.w == uVar4) {
      do {
        p = myproc();
        iVar2 = killed(p);
        if (iVar2 != 0) {
          release(&cons.lock);
          return -1;
        }
        sleep(&cons.r,&cons.lock);
        uVar4 = (ulong)(int)cons.r;
      } while ((long)(int)cons.w == uVar4);
    }
    cons.r = (uint)uVar4 + 1;
    cVar1 = cons.buf[uVar4 & 0x7f];
    if (cVar1 == '\x04') {
      if ((uint)uVar5 < (uint)n) {
        cons.r = (uint)uVar4;
      }
      break;
    }
    local_51[0] = cVar1;
    uVar3 = either_copyout(user_dst,dst,local_51,1);
    if ((ulong)uVar3 == 0xffffffffffffffff) break;
    dst = dst + 1;
    uVar5 = (ulong)(int)((uint)uVar5 - 1);
    if (cVar1 == '\n') break;
  }
  release(&cons.lock);
  return n - (int)uVar5;
}


// Function: consputc

void consputc(int c)

{
  if (c == 0x100) {
    uartputc_sync(8);
    uartputc_sync(0x20);
    uartputc_sync(8);
  }
  else {
    uartputc_sync(c);
  }
  return;
}


// Function: consoleintr

void consoleintr(int c)

{
  uint uVar1;
  ulong uVar2;
  
  acquire(&cons.lock);
  if (c == 0x15) {
    if (cons.w != cons.e) {
      do {
        if (cons.buf[(long)(int)(cons.e - 1) & 0x7f] == '\n') break;
        cons.e = cons.e - 1;
        consputc(0x100);
      } while (cons.w != cons.e);
    }
    goto LAB_ram_800002dc;
  }
  if ((uint)c < 0x16) {
    if (c == 8) {
LAB_ram_800003b6:
      if (cons.w != cons.e) {
        cons.e = cons.e - 1;
        consputc(0x100);
      }
      goto LAB_ram_800002dc;
    }
    if (c == 0x10) {
      procdump();
      goto LAB_ram_800002dc;
    }
    if (c == 0) goto LAB_ram_800002dc;
  }
  else if (c == 0x7f) goto LAB_ram_800003b6;
  if (cons.e - cons.r < 0x80) {
    if (c == 0xd) {
      consputc(10);
      uVar2 = (ulong)(int)cons.e;
      uVar1 = cons.e + 1;
      cons.e = uVar1;
      cons.buf[uVar2 & 0x7f] = '\n';
    }
    else {
      consputc(c);
      uVar2 = (ulong)(int)cons.e;
      uVar1 = cons.e + 1;
      cons.e = uVar1;
      cons.buf[uVar2 & 0x7f] = (char)c;
      if (((c != 10) && (c != 4)) && (uVar1 - cons.r != 0x80)) goto LAB_ram_800002dc;
    }
    cons.w = uVar1;
    wakeup(&cons.r);
  }
LAB_ram_800002dc:
  release(&cons.lock);
  return;
}


// Function: consoleinit

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void consoleinit(void)

{
  initlock(&cons.lock,"cons");
  uartinit();
  devsw[1].read = consoleread;
  devsw[1].write = consolewrite;
  return;
}


// Function: printint

void printint(longlong xx,int base,int sign)

{
  bool bVar1;
  int iVar2;
  bool bVar3;
  char *pcVar4;
  ulong uVar5;
  long lVar6;
  char acStack_39 [25];
  
                    /* Unresolved local var: char[20] buf@[???]
                       Unresolved local var: int i@[???]
                       Unresolved local var: ulonglong x@[???] */
  uVar5 = (ulong)(uint)base;
  if ((sign == 0) || (-1 < xx)) {
    bVar3 = false;
  }
  else {
    xx = -xx;
    bVar3 = true;
  }
  pcVar4 = acStack_39;
  lVar6 = 0;
  do {
    pcVar4 = pcVar4 + 1;
    iVar2 = (int)lVar6;
    lVar6 = (long)(iVar2 + 1);
    *pcVar4 = "0123456789abcdef"[(ulong)xx % uVar5];
    bVar1 = uVar5 <= (ulong)xx;
    xx = (ulong)xx / uVar5;
  } while (bVar1);
  if (bVar3) {
    acStack_39[lVar6 + 1] = '-';
    lVar6 = (long)(iVar2 + 2);
  }
  if (0 < lVar6) {
    pcVar4 = acStack_39 + lVar6 + 1;
    do {
      consputc((uint)(byte)pcVar4[-1]);
      pcVar4 = pcVar4 + -1;
    } while (pcVar4 != acStack_39 + (lVar6 - (ulong)((int)lVar6 - 1)));
  }
  return;
}


// Function: printf

int printf(char *fmt,...)

{
  byte bVar1;
  byte bVar2;
  int iVar3;
  uint uVar4;
  ulong in_a1;
  undefined8 in_a2;
  char cVar5;
  undefined8 in_a3;
  undefined8 in_a4;
  ulong *puVar6;
  undefined8 in_a5;
  undefined8 in_a6;
  undefined8 in_a7;
  byte *pbVar7;
  int iVar8;
  long lVar9;
  ulong uVar10;
  ulong *puStack_b8;
  ulong local_38;
  undefined8 local_30;
  undefined8 local_28;
  undefined8 local_20;
  undefined8 uStack_18;
  undefined8 uStack_10;
  undefined8 uStack_8;
  
                    /* Unresolved local var: va_list ap@[???]
                       Unresolved local var: int i@[???]
                       Unresolved local var: int cx@[???]
                       Unresolved local var: int c0@[???]
                       Unresolved local var: int c1@[???]
                       Unresolved local var: int c2@[???]
                       Unresolved local var: char * s@[???] */
  local_38 = in_a1;
  local_30 = in_a2;
  local_28 = in_a3;
  local_20 = in_a4;
  uStack_18 = in_a5;
  uStack_10 = in_a6;
  uStack_8 = in_a7;
  if (panicking == 0) {
    acquire(&pr.lock);
  }
  puStack_b8 = &local_38;
  uVar4 = (uint)(byte)*fmt;
  if (uVar4 != 0) {
    lVar9 = 0;
    do {
      iVar8 = (int)lVar9;
      if (uVar4 == 0x25) {
        iVar3 = iVar8 + 1;
        bVar1 = fmt[iVar3];
        if (bVar1 == 0) break;
        bVar2 = (fmt + iVar3)[1];
        cVar5 = '\0';
        if (bVar2 != 0) {
          cVar5 = fmt[(long)iVar3 + 2];
        }
        if (bVar1 == 100) {
          printint((long)(int)(uint)*puStack_b8,10,1);
          puStack_b8 = puStack_b8 + 1;
        }
        else if (bVar1 == 0x6c) {
          if (bVar2 == 100) {
            printint(*puStack_b8,10,1);
            iVar3 = iVar8 + 2;
            puStack_b8 = puStack_b8 + 1;
          }
          else if (bVar2 == 0x6c) {
            if (cVar5 == 'd') {
              printint(*puStack_b8,10,1);
              iVar3 = iVar8 + 3;
              puStack_b8 = puStack_b8 + 1;
            }
            else if (cVar5 == 'u') {
              printint(*puStack_b8,10,0);
              iVar3 = iVar8 + 3;
              puStack_b8 = puStack_b8 + 1;
            }
            else {
              if (cVar5 != 'x') goto LAB_ram_80000602;
              printint(*puStack_b8,0x10,0);
              iVar3 = iVar8 + 3;
              puStack_b8 = puStack_b8 + 1;
            }
          }
          else if (bVar2 == 0x75) {
            printint(*puStack_b8,10,0);
            iVar3 = iVar8 + 2;
            puStack_b8 = puStack_b8 + 1;
          }
          else if (bVar2 == 0x78) {
            printint(*puStack_b8,0x10,0);
            iVar3 = iVar8 + 2;
            puStack_b8 = puStack_b8 + 1;
          }
          else {
LAB_ram_80000602:
            consputc(0x25);
            consputc((uint)bVar1);
          }
        }
        else if (bVar1 == 0x75) {
          printint((ulong)(uint)*puStack_b8,10,0);
          puStack_b8 = puStack_b8 + 1;
        }
        else if (bVar1 == 0x78) {
          printint((ulong)(uint)*puStack_b8,0x10,0);
          puStack_b8 = puStack_b8 + 1;
        }
        else if (bVar1 == 0x70) {
          puVar6 = puStack_b8 + 1;
          uVar10 = *puStack_b8;
                    /* Unresolved local var: int i@[???] */
          consputc(0x30);
          consputc(0x78);
          iVar8 = 0x10;
          do {
            consputc((uint)(byte)"0123456789abcdef"[uVar10 >> 0x3c]);
            uVar10 = uVar10 << 4;
            iVar8 = iVar8 + -1;
            puStack_b8 = puVar6;
          } while (iVar8 != 0);
        }
        else if (bVar1 == 99) {
          consputc((uint)*puStack_b8);
          puStack_b8 = puStack_b8 + 1;
        }
        else if (bVar1 == 0x73) {
          puVar6 = puStack_b8 + 1;
          pbVar7 = (byte *)*puStack_b8;
          puStack_b8 = puVar6;
          if (pbVar7 == (byte *)0x0) {
            pbVar7 = &UNK_ram_80007008;
            uVar4 = 0x28;
          }
          else {
            uVar4 = (uint)*pbVar7;
            if (uVar4 == 0) goto LAB_ram_80000574;
          }
          do {
            consputc(uVar4);
            pbVar7 = pbVar7 + 1;
            uVar4 = (uint)*pbVar7;
          } while (uVar4 != 0);
        }
        else {
          if (bVar1 != 0x25) goto LAB_ram_80000602;
          consputc(0x25);
        }
      }
      else {
        consputc(uVar4);
        iVar3 = iVar8;
      }
LAB_ram_80000574:
      lVar9 = (long)(iVar3 + 1);
      uVar4 = (uint)(byte)fmt[lVar9];
    } while (uVar4 != 0);
  }
  if (panicking == 0) {
    release(&pr.lock);
  }
  return 0;
}


// Function: panic

void panic(char *s)

{
  panicking = 1;
  printf("panic: ");
  printf("%s\n",s);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: printfinit

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void printfinit(void)

{
  initlock(&pr.lock,"pr");
  return;
}


// Function: uartinit

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void uartinit(void)

{
  DAT_ram_10000000 = 3;
  DAT_ram_10000003 = 3;
  DAT_ram_10000002 = 7;
  DAT_ram_10000001 = 3;
  initlock(&tx_lock,"uart");
  return;
}


// Function: uartwrite

void uartwrite(char *buf,int n)

{
  char *pcVar1;
  
                    /* Unresolved local var: int i@[???] */
  acquire(&tx_lock);
  if ((ulong)(uint)n != 0) {
    pcVar1 = buf + (uint)n;
    do {
      while (tx_busy != 0) {
        sleep(&tx_chan,&tx_lock);
      }
      DAT_ram_10000000 = *buf;
      tx_busy = 1;
      buf = buf + 1;
    } while (buf != pcVar1);
  }
  release(&tx_lock);
  return;
}


// Function: uartputc_sync

void uartputc_sync(int c)

{
  if (panicking == 0) {
    push_off();
  }
  if (panicked != 0) {
    do {
                    /* WARNING: Do nothing block with infinite loop */
    } while( true );
  }
  do {
  } while ((DAT_ram_10000005 & 0x20) == 0);
  DAT_ram_10000000 = (undefined1)c;
  if (panicking == 0) {
    pop_off();
  }
  return;
}


// Function: uartgetc

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

int uartgetc(void)

{
  uint uVar1;
  
  if ((DAT_ram_10000005 & 1) == 0) {
    uVar1 = 0xffffffff;
  }
  else {
    uVar1 = (uint)DAT_ram_10000000;
  }
  return uVar1;
}


// Function: uartintr

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void uartintr(void)

{
  uint c;
  
  acquire(&tx_lock);
  if ((DAT_ram_10000005 & 0x20) != 0) {
    tx_busy = 0;
    wakeup(&tx_chan);
  }
  release(&tx_lock);
                    /* Unresolved local var: int c@[???] */
  while (c = uartgetc(), (ulong)c != 0xffffffffffffffff) {
    consoleintr(c);
  }
  return;
}


// Function: kfree

void kfree(void *pa)

{
                    /* Unresolved local var: run * r@[???] */
  if (((((ulong)pa & 0xfff) == 0) && ((void *)((long)&disk.vdisk_lock.cpu + 7) < pa)) &&
     (pa < (void *)0x88000000)) {
    memset(pa,1,0x1000);
    acquire(&kmem.lock);
    *(run **)pa = kmem.freelist;
    kmem.freelist = pa;
    release(&kmem.lock);
    return;
  }
                    /* WARNING: Subroutine does not return */
  panic("kfree");
}


// Function: freerange

void freerange(void *pa_start,void *pa_end)

{
  void *pa;
  
                    /* Unresolved local var: char * p@[???] */
  pa = (void *)((long)pa_start + 0xfffU & 0xfffffffffffff000);
  while ((void *)((long)pa + 0x1000U) <= pa_end) {
    kfree(pa);
    pa = (void *)((long)pa + 0x1000U);
  }
  return;
}


// Function: kinit

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void kinit(void)

{
  initlock(&kmem.lock,"kmem");
  freerange(&end,(void *)0x87fff000);
  return;
}


// Function: kalloc

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void * kalloc(void)

{
  run *dst;
  
                    /* Unresolved local var: run * r@[???] */
  acquire(&kmem.lock);
  dst = kmem.freelist;
  if (kmem.freelist == (run *)0x0) {
    release(&kmem.lock);
  }
  else {
    kmem.freelist = (kmem.freelist)->next;
    release(&kmem.lock);
    memset(dst,5,0x1000);
  }
  return dst;
}


// Function: initlock

void initlock(spinlock *lk,char *name)

{
  lk->name = name;
  lk->locked = 0;
  lk->cpu = (cpu *)0x0;
  return;
}


// Function: holding

int holding(spinlock *lk)

{
  cpu *pcVar1;
  cpu *pcVar2;
  
                    /* Unresolved local var: int r@[???] */
  if (lk->locked == 0) {
    return 0;
  }
  pcVar1 = lk->cpu;
  pcVar2 = mycpu();
  return (int)(pcVar1 == pcVar2);
}


// Function: push_off

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void push_off(void)

{
  ulong uVar1;
  cpu *pcVar2;
  
                    /* Unresolved local var: int old@[???] */
  uVar1 = sstatus;
                    /* Unresolved local var: uint64 x@[???] */
                    /* Unresolved local var: uint64 x@[???] */
  sstatus = sstatus & 0xfffffffffffffffd;
  pcVar2 = mycpu();
  if (pcVar2->noff == 0) {
    pcVar2 = mycpu();
    pcVar2->intena = (uint)(uVar1 >> 1) & 1;
  }
  pcVar2 = mycpu();
  pcVar2->noff = pcVar2->noff + 1;
  return;
}


// Function: acquire

void acquire(spinlock *lk)

{
  uint uVar1;
  int iVar2;
  cpu *pcVar3;
  
  push_off();
  iVar2 = holding(lk);
  if (iVar2 == 0) {
    do {
      uVar1 = lk->locked;
      lk->locked = 1;
    } while (uVar1 != 0);
    fence();
    pcVar3 = mycpu();
    lk->cpu = pcVar3;
    return;
  }
                    /* WARNING: Subroutine does not return */
  panic("acquire");
}


// Function: pop_off

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void pop_off(void)

{
  int iVar1;
  cpu *pcVar2;
  
                    /* Unresolved local var: cpu * c@[???] */
  pcVar2 = mycpu();
                    /* Unresolved local var: uint64 x@[???] */
  if ((sstatus & 2) != 0) {
                    /* WARNING: Subroutine does not return */
    panic("pop_off - interruptible");
  }
  if (0 < pcVar2->noff) {
    iVar1 = pcVar2->noff + -1;
    pcVar2->noff = iVar1;
    if ((iVar1 == 0) && (pcVar2->intena != 0)) {
                    /* Unresolved local var: uint64 x@[???] */
      sstatus = sstatus | 2;
    }
    return;
  }
                    /* WARNING: Subroutine does not return */
  panic("pop_off");
}


// Function: release

void release(spinlock *lk)

{
  int iVar1;
  
  iVar1 = holding(lk);
  if (iVar1 != 0) {
    lk->cpu = (cpu *)0x0;
    fence();
    fence();
    lk->locked = 0;
    pop_off();
    return;
  }
                    /* WARNING: Subroutine does not return */
  panic("release");
}


// Function: memset

void * memset(void *dst,int c,uint n)

{
  undefined1 *puVar1;
  
                    /* Unresolved local var: char * cdst@[DW_OP_reg10(a0)]
                       Unresolved local var: int i@[???] */
  if ((ulong)n != 0) {
    puVar1 = dst;
    do {
      *puVar1 = (char)c;
      puVar1 = puVar1 + 1;
    } while (puVar1 != (undefined1 *)((ulong)n + (long)dst));
  }
  return dst;
}


// Function: memcmp

int memcmp(void *v1,void *v2,uint n)

{
  byte *pbVar1;
  
                    /* Unresolved local var: uchar * s1@[???]
                       Unresolved local var: uchar * s2@[DW_OP_reg11(a1)] */
  if (n != 0) {
    pbVar1 = (byte *)((ulong)(n - 1) + 1 + (long)v1);
    do {
      if (*(byte *)v1 != *(byte *)v2) {
        return (uint)*(byte *)v1 - (uint)*(byte *)v2;
      }
      v1 = (void *)((long)v1 + 1);
      v2 = (void *)((long)v2 + 1);
    } while (v1 != pbVar1);
  }
  return 0;
}


// Function: memmove

void * memmove(void *dst,void *src,uint n)

{
  undefined1 *puVar1;
  ulong uVar2;
  undefined1 *puVar3;
  undefined1 *puVar4;
  
                    /* Unresolved local var: char * s@[???]
                       Unresolved local var: char * d@[???] */
  uVar2 = (ulong)n;
  if (uVar2 != 0) {
    if ((src < dst) && (puVar4 = (undefined1 *)((long)src + uVar2), dst < puVar4)) {
      puVar3 = (undefined1 *)(uVar2 + (long)dst);
      puVar1 = puVar4 + ~(ulong)(n - 1);
      do {
        puVar4 = puVar4 + -1;
        puVar3 = puVar3 + -1;
        *puVar3 = *puVar4;
      } while (puVar4 != puVar1);
    }
    else {
      puVar4 = src;
      puVar3 = dst;
      do {
        puVar1 = puVar4 + 1;
        *puVar3 = *puVar4;
        puVar4 = puVar1;
        puVar3 = puVar3 + 1;
      } while ((undefined1 *)((long)src + uVar2) != puVar1);
    }
  }
  return dst;
}


// Function: memcpy

void * memcpy(void *dst,void *src,uint n)

{
  void *pvVar1;
  
  pvVar1 = memmove(dst,src,n);
  return pvVar1;
}


// Function: strncmp

int strncmp(char *p,char *q,uint n)

{
  ulong uVar1;
  
  uVar1 = (ulong)n;
  while( true ) {
    if (uVar1 == 0) {
      return 0;
    }
    if ((*p == 0) || (*q != *p)) break;
    uVar1 = (ulong)((int)uVar1 + -1);
    p = p + 1;
    q = q + 1;
  }
  return (uint)(byte)*p - (uint)(byte)*q;
}


// Function: strncpy

char * strncpy(char *s,char *t,int n)

{
  char cVar1;
  int iVar2;
  ulong uVar3;
  ulong uVar4;
  char *pcVar5;
  char *pcVar7;
  char *pcVar6;
  
                    /* Unresolved local var: char * os@[DW_OP_reg10(a0)] */
  uVar3 = (ulong)(uint)n;
  pcVar6 = s;
  do {
    iVar2 = (int)uVar3;
    uVar4 = (ulong)(iVar2 + -1);
    if ((long)uVar3 < 1) {
      return s;
    }
    pcVar7 = pcVar6 + 1;
    cVar1 = *t;
    *pcVar6 = cVar1;
    t = t + 1;
    uVar3 = uVar4;
    pcVar6 = pcVar7;
  } while (cVar1 != '\0');
  if (0 < (long)uVar4) {
    do {
      pcVar5 = pcVar6 + 1;
      *pcVar6 = '\0';
      pcVar6 = pcVar5;
    } while (0 < ((int)pcVar7 + iVar2 + -1) - (int)pcVar5);
  }
  return s;
}


// Function: safestrcpy

char * safestrcpy(char *s,char *t,int n)

{
  char cVar1;
  char *pcVar2;
  char *pcVar3;
  char *pcVar4;
  
                    /* Unresolved local var: char * os@[DW_OP_reg10(a0)] */
  if (n != 0) {
    pcVar2 = t;
    pcVar3 = s;
    do {
      pcVar4 = pcVar3;
      if (pcVar2 == t + (n - 1)) break;
      pcVar4 = pcVar3 + 1;
      cVar1 = *pcVar2;
      *pcVar3 = cVar1;
      pcVar2 = pcVar2 + 1;
      pcVar3 = pcVar4;
    } while (cVar1 != '\0');
    *pcVar4 = '\0';
  }
  return s;
}


// Function: strlen

int strlen(char *s)

{
  char *pcVar1;
  int iVar2;
  char *pcVar3;
  
                    /* Unresolved local var: int n@[???] */
  if (*s == '\0') {
    iVar2 = 0;
  }
  else {
    pcVar1 = s + 1;
    do {
      pcVar3 = pcVar1;
      pcVar1 = pcVar3 + 1;
    } while (*pcVar3 != '\0');
    iVar2 = ((int)pcVar3 - (int)(s + 1)) + 1;
  }
  return iVar2;
}


// Function: main

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void main(void)

{
  int iVar1;
  uint uVar2;
  
  iVar1 = cpuid();
  if (iVar1 == 0) {
    consoleinit();
    printfinit();
    printf("\n");
    printf("xv6 kernel is booting\n");
    printf("\n");
    kinit();
    kvminit();
    kvminithart();
    procinit();
    trapinit();
    trapinithart();
    plicinit();
    plicinithart();
    binit();
    iinit();
    fileinit();
    virtio_disk_init();
    userinit();
    fence();
    started = 1;
  }
  else {
    do {
    } while (started == 0);
    fence();
    uVar2 = cpuid();
    printf("hart %d starting\n",(ulong)uVar2);
    kvminithart();
    trapinithart();
    plicinithart();
  }
                    /* WARNING: Subroutine does not return */
  scheduler();
}


// Function: kvminithart

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void kvminithart(void)

{
  sfence.vma(0,0);
  satp = (ulong)kernel_pagetable >> 0xc | 0x8000000000000000;
  sfence.vma(0,0);
  return;
}


// Function: walk

pte_t * walk(pagetable_t pagetable,uint64 va,int alloc)

{
  ulong uVar1;
  ulong *puVar2;
  ulong uVar3;
  
  uVar3 = 0x1e;
                    /* Unresolved local var: int level@[???] */
  if (0x3fffffffff < va) {
                    /* WARNING: Subroutine does not return */
    panic("walk");
  }
  do {
    puVar2 = pagetable + (va >> (uVar3 & 0x3f) & 0x1ff);
    uVar1 = *puVar2;
    if ((uVar1 & 1) == 0) {
                    /* Unresolved local var: pte_t * pte@[???] */
      if (alloc == 0) {
        return (pte_t *)0x0;
      }
      pagetable = kalloc();
      if (pagetable == (pagetable_t)0x0) {
        return (pte_t *)0x0;
      }
      memset(pagetable,0,0x1000);
      *puVar2 = ((ulong)pagetable >> 0xc) << 10 | 1;
    }
    else {
      pagetable = (pagetable_t)((uVar1 >> 10) << 0xc);
    }
    uVar3 = (ulong)((int)uVar3 + -9);
    if (uVar3 == 0xc) {
      return pagetable + (va >> 0xc & 0x1ff);
    }
  } while( true );
}


// Function: walkaddr

uint64 walkaddr(pagetable_t pagetable,uint64 va)

{
  pte_t *ppVar1;
  uint64 uVar2;
  
                    /* Unresolved local var: pte_t * pte@[???]
                       Unresolved local var: uint64 pa@[???] */
  if (0x3fffffffff < va) {
    return 0;
  }
  ppVar1 = walk(pagetable,va,0);
  if (ppVar1 == (pte_t *)0x0) {
    uVar2 = 0;
  }
  else {
    uVar2 = 0;
    if ((*ppVar1 & 0x11) == 0x11) {
      uVar2 = (*ppVar1 >> 10) << 0xc;
    }
  }
  return uVar2;
}


// Function: mappages

int mappages(pagetable_t pagetable,uint64 va,uint64 size,uint64 pa,int perm)

{
  pte_t *ppVar1;
  uint64 uVar2;
  long lVar3;
  
                    /* Unresolved local var: uint64 a@[???]
                       Unresolved local var: uint64 last@[???]
                       Unresolved local var: pte_t * pte@[???] */
  if ((va & 0xfff) != 0) {
                    /* WARNING: Subroutine does not return */
    panic("mappages: va not aligned");
  }
  if ((size & 0xfff) == 0) {
    if (size == 0) {
                    /* WARNING: Subroutine does not return */
      panic("mappages: size");
    }
    uVar2 = (size - 0x1000) + va;
    lVar3 = pa - va;
    while( true ) {
      ppVar1 = walk(pagetable,va,1);
      if (ppVar1 == (pte_t *)0x0) {
        return -1;
      }
      if ((*ppVar1 & 1) != 0) break;
      *ppVar1 = (va + lVar3 >> 0xc) << 10 | (ulong)(uint)perm | 1;
      if (va == uVar2) {
        return 0;
      }
      va = va + 0x1000;
    }
                    /* WARNING: Subroutine does not return */
    panic("mappages: remap");
  }
                    /* WARNING: Subroutine does not return */
  panic("mappages: size not aligned");
}


// Function: kvmmap

void kvmmap(pagetable_t kpgtbl,uint64 va,uint64 pa,uint64 sz,int perm)

{
  int iVar1;
  
  iVar1 = mappages(kpgtbl,va,sz,pa,perm);
  if (iVar1 == 0) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  panic("kvmmap");
}


// Function: kvmmake

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

pagetable_t kvmmake(void)

{
  pagetable_t kpgtbl;
  
                    /* Unresolved local var: pagetable_t kpgtbl@[???] */
  kpgtbl = kalloc();
  memset(kpgtbl,0,0x1000);
  kvmmap(kpgtbl,0x10000000,0x10000000,0x1000,6);
  kvmmap(kpgtbl,0x10001000,0x10001000,0x1000,6);
  kvmmap(kpgtbl,0xc000000,0xc000000,0x4000000,6);
  kvmmap(kpgtbl,0x80000000,0x80000000,0x7000,10);
  kvmmap(kpgtbl,0x80007000,0x80007000,0x7ff9000,6);
  kvmmap(kpgtbl,0x3ffffff000,0x80006000,0x1000,10);
  proc_mapstacks(kpgtbl);
  return kpgtbl;
}


// Function: kvminit

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void kvminit(void)

{
  kernel_pagetable = kvmmake();
  return;
}


// Function: uvmcreate

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

pagetable_t uvmcreate(void)

{
  pagetable_t dst;
  
                    /* Unresolved local var: pagetable_t pagetable@[???] */
  dst = kalloc();
  if (dst != (pagetable_t)0x0) {
    memset(dst,0,0x1000);
  }
  return dst;
}


// Function: uvmunmap

void uvmunmap(pagetable_t pagetable,uint64 va,uint64 npages,int do_free)

{
  pte_t *ppVar1;
  ulong uVar2;
  
                    /* Unresolved local var: uint64 a@[???]
                       Unresolved local var: pte_t * pte@[???] */
  if ((va & 0xfff) == 0) {
    uVar2 = npages * 0x1000 + va;
    for (; va < uVar2; va = va + 0x1000) {
      ppVar1 = walk(pagetable,va,0);
      if ((ppVar1 != (pte_t *)0x0) && ((*ppVar1 & 1) != 0)) {
        if (do_free != 0) {
                    /* Unresolved local var: uint64 pa@[???] */
          kfree((void *)((*ppVar1 >> 10) << 0xc));
        }
        *ppVar1 = 0;
      }
    }
    return;
  }
                    /* WARNING: Subroutine does not return */
  panic("uvmunmap: not aligned");
}


// Function: uvmdealloc

uint64 uvmdealloc(pagetable_t pagetable,uint64 oldsz,uint64 newsz)

{
  ulong va;
  ulong uVar1;
  
  if (newsz < oldsz) {
    va = newsz + 0xfff & 0xfffffffffffff000;
    uVar1 = oldsz + 0xfff & 0xfffffffffffff000;
    oldsz = newsz;
    if (va < uVar1) {
                    /* Unresolved local var: int npages@[???] */
      uvmunmap(pagetable,va,(long)(int)(uVar1 - va >> 0xc),1);
    }
  }
  return oldsz;
}


// Function: uvmalloc

uint64 uvmalloc(pagetable_t pagetable,uint64 oldsz,uint64 newsz,int xperm)

{
  int iVar1;
  void *dst;
  ulong oldsz_00;
  ulong newsz_00;
  
                    /* Unresolved local var: char * mem@[???]
                       Unresolved local var: uint64 a@[???] */
  if (newsz < oldsz) {
    return oldsz;
  }
  newsz_00 = oldsz + 0xfff & 0xfffffffffffff000;
  if (newsz_00 < newsz) {
    oldsz_00 = newsz_00;
    do {
      dst = kalloc();
      if (dst == (void *)0x0) {
        uvmdealloc(pagetable,oldsz_00,newsz_00);
        return 0;
      }
      memset(dst,0,0x1000);
      iVar1 = mappages(pagetable,oldsz_00,0x1000,(uint64)dst,xperm | 0x12);
      if (iVar1 != 0) {
        kfree(dst);
        uvmdealloc(pagetable,oldsz_00,newsz_00);
        return 0;
      }
      oldsz_00 = oldsz_00 + 0x1000;
    } while (oldsz_00 < newsz);
  }
  return newsz;
}


// Function: freewalk

void freewalk(pagetable_t pagetable)

{
  pagetable_t puVar1;
  ulong uVar2;
  
                    /* Unresolved local var: int i@[???] */
  puVar1 = pagetable;
                    /* Unresolved local var: pte_t pte@[???] */
  do {
    uVar2 = *puVar1;
    if ((uVar2 & 0xf) == 1) {
                    /* Unresolved local var: uint64 child@[???] */
      freewalk((pagetable_t)((uVar2 >> 10) << 0xc));
      *puVar1 = 0;
    }
    else if ((uVar2 & 1) != 0) {
                    /* WARNING: Subroutine does not return */
      panic("freewalk: leaf");
    }
    puVar1 = puVar1 + 1;
  } while (puVar1 != pagetable + 0x200);
  kfree(pagetable);
  return;
}


// Function: uvmfree

void uvmfree(pagetable_t pagetable,uint64 sz)

{
  if (sz != 0) {
    uvmunmap(pagetable,0,sz + 0xfff >> 0xc,1);
  }
  freewalk(pagetable);
  return;
}


// Function: uvmcopy

int uvmcopy(pagetable_t old,pagetable_t new,uint64 sz)

{
  ulong va;
  int iVar1;
  pte_t *ppVar2;
  void *dst;
  ulong uVar3;
  
                    /* Unresolved local var: pte_t * pte@[???]
                       Unresolved local var: uint64 pa@[???]
                       Unresolved local var: uint64 i@[???]
                       Unresolved local var: uint flags@[???]
                       Unresolved local var: char * mem@[???] */
  if (sz == 0) {
    return 0;
  }
  va = 0;
  do {
    ppVar2 = walk(old,va,0);
    if ((ppVar2 != (pte_t *)0x0) && (uVar3 = *ppVar2, (uVar3 & 1) != 0)) {
      dst = kalloc();
      if (dst == (void *)0x0) {
LAB_ram_80001434:
        uvmunmap(new,0,va >> 0xc,1);
        return -1;
      }
      memmove(dst,(void *)((uVar3 >> 10) << 0xc),0x1000);
      iVar1 = mappages(new,va,0x1000,(uint64)dst,(uint)uVar3 & 0x3ff);
      if (iVar1 != 0) {
        kfree(dst);
        goto LAB_ram_80001434;
      }
    }
    va = va + 0x1000;
    if (sz <= va) {
      return 0;
    }
  } while( true );
}


// Function: uvmclear

void uvmclear(pagetable_t pagetable,uint64 va)

{
  pte_t *ppVar1;
  
                    /* Unresolved local var: pte_t * pte@[???] */
  ppVar1 = walk(pagetable,va,0);
  if (ppVar1 != (pte_t *)0x0) {
    *ppVar1 = *ppVar1 & 0xffffffffffffffef;
    return;
  }
                    /* WARNING: Subroutine does not return */
  panic("uvmclear");
}


// Function: copyinstr

int copyinstr(pagetable_t pagetable,char *dst,uint64 srcva,uint64 max)

{
  ulong va;
  uint64 uVar1;
  ulong uVar2;
  char *pcVar3;
  int iVar4;
  char *pcVar5;
  char *pcVar6;
  
                    /* Unresolved local var: uint64 n@[???]
                       Unresolved local var: uint64 va0@[???]
                       Unresolved local var: uint64 pa0@[???]
                       Unresolved local var: int got_null@[???] */
  if (max == 0) {
    return -1;
  }
  do {
    va = srcva & 0xfffffffffffff000;
    uVar1 = walkaddr(pagetable,va);
    if (uVar1 == 0) {
      return -1;
    }
    uVar2 = (va - srcva) + 0x1000;
    if (max < uVar2) {
      uVar2 = max;
    }
    if (uVar2 != 0) {
      pcVar6 = dst;
      do {
        pcVar5 = pcVar6;
        if (pcVar5[((uVar1 + srcva) - va) - (long)dst] == '\0') {
          *pcVar5 = '\0';
          iVar4 = 1;
          goto LAB_ram_800014b8;
        }
        *pcVar5 = pcVar5[((uVar1 + srcva) - va) - (long)dst];
        pcVar6 = pcVar5 + 1;
      } while (pcVar6 != dst + uVar2);
      pcVar3 = dst + (max - 1);
      max = (long)pcVar3 - (long)pcVar5;
      dst = pcVar6;
      if (pcVar5 == pcVar3) {
        iVar4 = 0;
LAB_ram_800014b8:
        return iVar4 + -1;
      }
    }
    srcva = va + 0x1000;
  } while( true );
}


// Function: ismapped

int ismapped(pagetable_t pagetable,uint64 va)

{
  uint uVar1;
  pte_t *ppVar2;
  
                    /* Unresolved local var: pte_t * pte@[???] */
  ppVar2 = walk(pagetable,va,0);
  if (ppVar2 == (pte_t *)0x0) {
    uVar1 = 0;
  }
  else {
    uVar1 = (uint)*ppVar2 & 1;
  }
  return uVar1;
}


// Function: vmfault

uint64 vmfault(pagetable_t pagetable,uint64 va,int read)

{
  int iVar1;
  proc *ppVar2;
  void *dst;
  void *pvVar3;
  
                    /* Unresolved local var: uint64 mem@[???]
                       Unresolved local var: proc * p@[???] */
  ppVar2 = myproc();
  if (va < ppVar2->sz) {
    iVar1 = ismapped(pagetable,va & 0xfffffffffffff000);
    pvVar3 = (void *)0x0;
    if ((iVar1 == 0) && (dst = kalloc(), pvVar3 = (void *)0x0, dst != (void *)0x0)) {
      memset(dst,0,0x1000);
      iVar1 = mappages(ppVar2->pagetable,va & 0xfffffffffffff000,0x1000,(uint64)dst,0x16);
      pvVar3 = dst;
      if (iVar1 != 0) {
        kfree(dst);
        pvVar3 = (void *)0x0;
      }
    }
  }
  else {
    pvVar3 = (void *)0x0;
  }
  return (uint64)pvVar3;
}


// Function: copyout

int copyout(pagetable_t pagetable,uint64 dstva,char *src,uint64 len)

{
  ulong va;
  uint64 uVar1;
  pte_t *ppVar2;
  ulong uVar3;
  ulong uVar4;
  
                    /* Unresolved local var: uint64 n@[???]
                       Unresolved local var: uint64 va0@[???]
                       Unresolved local var: uint64 pa0@[???]
                       Unresolved local var: pte_t * pte@[???] */
  if (len == 0) {
    return 0;
  }
  va = dstva & 0xfffffffffffff000;
  do {
    if (0x3fffffffff < va) {
      return -1;
    }
    uVar1 = walkaddr(pagetable,va);
    if ((uVar1 == 0) && (uVar1 = vmfault(pagetable,va,0), uVar1 == 0)) {
      return -1;
    }
    ppVar2 = walk(pagetable,va,0);
    if ((*ppVar2 & 4) == 0) {
      return -1;
    }
    uVar4 = va + 0x1000;
    uVar3 = uVar4 - dstva;
    if (len < uVar4 - dstva) {
      uVar3 = len;
    }
    memmove((void *)((dstva - va) + uVar1),src,(uint)uVar3);
    len = len - uVar3;
    src = src + uVar3;
    va = uVar4;
    dstva = uVar4;
  } while (len != 0);
  return 0;
}


// Function: copyin

int copyin(pagetable_t pagetable,char *dst,uint64 srcva,uint64 len)

{
  ulong uVar1;
  uint64 uVar2;
  ulong va;
  
                    /* Unresolved local var: uint64 n@[???]
                       Unresolved local var: uint64 va0@[???]
                       Unresolved local var: uint64 pa0@[???] */
  if (len == 0) {
    return 0;
  }
  do {
    va = srcva & 0xfffffffffffff000;
    uVar2 = walkaddr(pagetable,va);
    if ((uVar2 == 0) && (uVar2 = vmfault(pagetable,va,0), uVar2 == 0)) {
      return -1;
    }
    uVar1 = (va - srcva) + 0x1000;
    if (len < uVar1) {
      uVar1 = len;
    }
    memmove(dst,(void *)((srcva - va) + uVar2),(uint)uVar1);
    len = len - uVar1;
    dst = dst + uVar1;
    srcva = va + 0x1000;
  } while (len != 0);
  return 0;
}


// Function: proc_mapstacks

void proc_mapstacks(pagetable_t kpgtbl)

{
  proc *ppVar1;
  void *pa;
  
                    /* Unresolved local var: proc * p@[???] */
  ppVar1 = proc;
                    /* Unresolved local var: char * pa@[???]
                       Unresolved local var: uint64 va@[???] */
  do {
    pa = kalloc();
    if (pa == (void *)0x0) {
                    /* WARNING: Subroutine does not return */
      panic("kalloc");
    }
    kvmmap(kpgtbl,0x3ffffff000 -
                  (long)(((int)((long)&ppVar1[-0x5b0665].context.s2 >> 3) * -0x5b05b05b + 1) *
                        0x2000),(uint64)pa,0x1000,6);
    ppVar1 = ppVar1 + 1;
  } while (ppVar1 != (proc *)&tickslock);
  return;
}


// Function: procinit

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void procinit(void)

{
  proc *lk;
  
                    /* Unresolved local var: proc * p@[???] */
  initlock(&pid_lock,"nextpid");
  initlock(&wait_lock,"wait_lock");
  lk = proc;
  do {
    initlock(&lk->lock,"proc");
    lk->state = UNUSED;
    lk->kstack = 0x3ffffff000 -
                 (long)(((int)((long)&lk[-0x5b0665].context.s2 >> 3) * -0x5b05b05b + 1) * 0x2000);
    lk = lk + 1;
  } while (lk != (proc *)&tickslock);
  return;
}


// Function: cpuid

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

int cpuid(void)

{
                    /* Unresolved local var: int id@[DW_OP_reg10(a0)] */
                    /* Unresolved local var: uint64 x@[???] */
  return (int)tp;
}


// Function: mycpu

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

cpu * mycpu(void)

{
                    /* Unresolved local var: int id@[???]
                       Unresolved local var: cpu * c@[???] */
                    /* Unresolved local var: int id@[???]
                       Unresolved local var: uint64 x@[???] */
  return cpus + (int)tp;
}


// Function: myproc

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

proc * myproc(void)

{
  proc *ppVar1;
  
                    /* Unresolved local var: cpu * c@[???]
                       Unresolved local var: proc * p@[???] */
  push_off();
                    /* Unresolved local var: int id@[???]
                       Unresolved local var: cpu * c@[???]
                       Unresolved local var: uint64 x@[???] */
  ppVar1 = cpus[(int)tp].proc;
  pop_off();
  return ppVar1;
}


// Function: forkret

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void forkret(void)

{
  uint uVar1;
  proc *lk;
  char *local_30;
  undefined8 local_28;
  
                    /* Unresolved local var: char[0] userret@[???]
                       Unresolved local var: proc * p@[???]
                       Unresolved local var: uint64 satp@[???]
                       Unresolved local var: uint64 trampoline_userret@[???] */
  lk = myproc();
  release(&lk->lock);
  if (forkret::first != 0) {
    fsinit(1);
    forkret::first = 0;
    fence();
    local_30 = "/init";
    local_28 = 0;
    uVar1 = kexec("/init",&local_30);
    lk->trapframe->a0 = (ulong)uVar1;
    if (lk->trapframe->a0 == 0xffffffffffffffff) {
                    /* WARNING: Subroutine does not return */
      panic("exec");
    }
  }
  prepare_return();
  (*(code *)&SUB_ram_3ffffff09c)((ulong)lk->pagetable >> 0xc | 0x8000000000000000);
  return;
}


// Function: allocpid

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

int allocpid(void)

{
  int iVar1;
  
                    /* Unresolved local var: int pid@[???] */
  acquire(&pid_lock);
  iVar1 = nextpid;
  nextpid = nextpid + 1;
  release(&pid_lock);
  return iVar1;
}


// Function: proc_pagetable

/* WARNING: Removing unreachable block (ram,0x80001a3e) */
/* WARNING: Removing unreachable block (ram,0x80001a32) */

pagetable_t proc_pagetable(proc *p)

{
  pagetable_t pagetable;
  
                    /* Unresolved local var: pagetable_t pagetable@[???] */
  pagetable = uvmcreate();
  if (pagetable != (pagetable_t)0x0) {
    mappages(pagetable,0x3ffffff000,0x1000,0x80006000,10);
    mappages(pagetable,0x3fffffe000,0x1000,(uint64)p->trapframe,6);
  }
  return pagetable;
}


// Function: proc_freepagetable

void proc_freepagetable(pagetable_t pagetable,uint64 sz)

{
  uvmunmap(pagetable,0x3ffffff000,1,0);
  uvmunmap(pagetable,0x3fffffe000,1,0);
  uvmfree(pagetable,sz);
  return;
}


// Function: freeproc

void freeproc(proc *p)

{
  if (p->trapframe != (trapframe *)0x0) {
    kfree(p->trapframe);
  }
  p->trapframe = (trapframe *)0x0;
  if (p->pagetable != (pagetable_t)0x0) {
    proc_freepagetable(p->pagetable,p->sz);
  }
  p->pagetable = (pagetable_t)0x0;
  p->sz = 0;
  p->pid = 0;
  p->parent = (proc *)0x0;
  p->name[0] = '\0';
  p->chan = (void *)0x0;
  p->killed = 0;
  p->xstate = 0;
  p->state = UNUSED;
  return;
}


// Function: allocproc

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

proc * allocproc(void)

{
  proc *p;
  int iVar1;
  trapframe *ptVar2;
  pagetable_t puVar3;
  
                    /* Unresolved local var: proc * p@[???] */
  p = proc;
  while (acquire(&p->lock), p->state != UNUSED) {
    release(&p->lock);
    p = p + 1;
    if (p == (proc *)&tickslock) {
      return (proc *)0x0;
    }
  }
  iVar1 = allocpid();
  p->pid = iVar1;
  p->state = USED;
  ptVar2 = kalloc();
  p->trapframe = ptVar2;
  if (ptVar2 == (trapframe *)0x0) {
    freeproc(p);
    release(&p->lock);
    return (proc *)0x0;
  }
  puVar3 = proc_pagetable(p);
  p->pagetable = puVar3;
  if (puVar3 != (pagetable_t)0x0) {
    memset(&p->context,0,0x70);
    (p->context).ra = (uint64)forkret;
    (p->context).sp = p->kstack + 0x1000;
    return p;
  }
  freeproc(p);
  release(&p->lock);
  return (proc *)0x0;
}


// Function: userinit

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void userinit(void)

{
  proc *lk;
  inode *piVar1;
  
                    /* Unresolved local var: proc * p@[???] */
  lk = allocproc();
  initproc = lk;
  piVar1 = namei("/");
  lk->cwd = piVar1;
  lk->state = RUNNABLE;
  release(&lk->lock);
  return;
}


// Function: growproc

/* WARNING: Removing unreachable block (ram,0x80001c20) */

int growproc(int n)

{
  proc *ppVar1;
  uint64 oldsz;
  ulong newsz;
  
                    /* Unresolved local var: uint64 sz@[???]
                       Unresolved local var: proc * p@[???] */
  ppVar1 = myproc();
  oldsz = ppVar1->sz;
  if ((ulong)(uint)n != 0) {
    newsz = (uint)n + oldsz;
    if (0x3fffffe000 < newsz) {
      return -1;
    }
    oldsz = uvmalloc(ppVar1->pagetable,oldsz,newsz,4);
    if (oldsz == 0) {
      return -1;
    }
  }
  ppVar1->sz = oldsz;
  return 0;
}


// Function: kfork

/* WARNING: Removing unreachable block (ram,0x80001cb6) */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

int kfork(void)

{
  file **ppfVar1;
  proc *ppVar2;
  proc *lk;
  uint64 uVar3;
  file *pfVar4;
  inode *piVar5;
  uint64 uVar6;
  uint64 uVar7;
  trapframe *ptVar8;
  trapframe *ptVar9;
  trapframe *ptVar10;
  int iVar11;
  file **ppfVar12;
  
                    /* Unresolved local var: int i@[???]
                       Unresolved local var: int pid@[???]
                       Unresolved local var: proc * np@[???]
                       Unresolved local var: proc * p@[???] */
  ppVar2 = myproc();
  lk = allocproc();
  if (lk == (proc *)0x0) {
    iVar11 = -1;
  }
  else {
    uvmcopy(ppVar2->pagetable,lk->pagetable,ppVar2->sz);
    lk->sz = ppVar2->sz;
    ptVar8 = ppVar2->trapframe;
    ptVar10 = lk->trapframe;
    ptVar9 = ptVar8 + 1;
    do {
      uVar3 = ptVar8->kernel_sp;
      uVar6 = ptVar8->kernel_trap;
      uVar7 = ptVar8->epc;
      ptVar10->kernel_satp = ptVar8->kernel_satp;
      ptVar10->kernel_sp = uVar3;
      ptVar10->kernel_trap = uVar6;
      ptVar10->epc = uVar7;
      ptVar8 = (trapframe *)&ptVar8->kernel_hartid;
      ptVar10 = (trapframe *)&ptVar10->kernel_hartid;
    } while (ptVar8 != ptVar9);
    lk->trapframe->a0 = 0;
    ppfVar1 = ppVar2->ofile;
    ppfVar12 = lk->ofile;
    do {
      if (*ppfVar1 != (file *)0x0) {
        pfVar4 = filedup(*ppfVar1);
        *ppfVar12 = pfVar4;
      }
      ppfVar1 = ppfVar1 + 1;
      ppfVar12 = ppfVar12 + 1;
    } while ((inode **)ppfVar1 != &ppVar2->cwd);
    piVar5 = idup(ppVar2->cwd);
    lk->cwd = piVar5;
    safestrcpy(lk->name,ppVar2->name,0x10);
    iVar11 = lk->pid;
    release(&lk->lock);
    acquire(&wait_lock);
    lk->parent = ppVar2;
    release(&wait_lock);
    acquire(&lk->lock);
    lk->state = RUNNABLE;
    release(&lk->lock);
  }
  return iVar11;
}


// Function: scheduler

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void scheduler(void)

{
  bool bVar1;
  proc *lk;
  long lVar2;
  
                    /* Unresolved local var: proc * p@[???]
                       Unresolved local var: cpu * c@[???] */
                    /* Unresolved local var: int id@[???]
                       Unresolved local var: cpu * c@[???]
                       Unresolved local var: uint64 x@[???] */
  lVar2 = (long)tp;
  cpus[lVar2].proc = (proc *)0x0;
                    /* Unresolved local var: int found@[???] */
  do {
                    /* Unresolved local var: uint64 x@[???] */
                    /* Unresolved local var: uint64 x@[???] */
    sstatus = sstatus & 0xfffffffffffffffd;
    bVar1 = false;
    lk = proc;
    do {
      acquire(&lk->lock);
      if (lk->state == RUNNABLE) {
        lk->state = RUNNING;
        cpus[lVar2].proc = lk;
        _xrv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0_zmmul1p0
                  (lVar2 * 0x80 + 0x8000f990,&lk->context);
        cpus[lVar2].proc = (proc *)0x0;
        bVar1 = true;
      }
      release(&lk->lock);
      lk = lk + 1;
    } while (lk != (proc *)&tickslock);
    if (!bVar1) {
      wfi();
    }
  } while( true );
}


// Function: sched

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void sched(void)

{
  int iVar1;
  int iVar2;
  proc *lk;
  
                    /* Unresolved local var: int intena@[???]
                       Unresolved local var: proc * p@[???] */
  lk = myproc();
  iVar2 = holding(&lk->lock);
  if (iVar2 == 0) {
                    /* WARNING: Subroutine does not return */
    panic("sched p->lock");
  }
  iVar2 = (int)tp;
                    /* Unresolved local var: int id@[???]
                       Unresolved local var: cpu * c@[???]
                       Unresolved local var: uint64 x@[???] */
  if (cpus[iVar2].noff != 1) {
                    /* WARNING: Subroutine does not return */
    panic("sched locks");
  }
  if (lk->state == RUNNING) {
                    /* WARNING: Subroutine does not return */
    panic("sched RUNNING");
  }
                    /* Unresolved local var: uint64 x@[???] */
  if ((sstatus & 2) == 0) {
                    /* Unresolved local var: int id@[???]
                       Unresolved local var: cpu * c@[???]
                       Unresolved local var: uint64 x@[???] */
    iVar1 = cpus[iVar2].intena;
                    /* Unresolved local var: int id@[???]
                       Unresolved local var: cpu * c@[???]
                       Unresolved local var: uint64 x@[???] */
    _xrv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0_zmmul1p0
              (&lk->context,(long)iVar2 * 0x80 + 0x8000f990);
                    /* Unresolved local var: int id@[???]
                       Unresolved local var: cpu * c@[???]
                       Unresolved local var: uint64 x@[???] */
    cpus[iVar2].intena = iVar1;
    return;
  }
                    /* WARNING: Subroutine does not return */
  panic("sched interruptible");
}


// Function: yield

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void yield(void)

{
  proc *lk;
  
                    /* Unresolved local var: proc * p@[???] */
  lk = myproc();
  acquire(&lk->lock);
  lk->state = RUNNABLE;
  sched();
  release(&lk->lock);
  return;
}


// Function: sleep

void sleep(void *chan,spinlock *lk)

{
  proc *lk_00;
  
                    /* Unresolved local var: proc * p@[???] */
  lk_00 = myproc();
  acquire(&lk_00->lock);
  release(lk);
  lk_00->chan = chan;
  lk_00->state = SLEEPING;
  sched();
  lk_00->chan = (void *)0x0;
  release(&lk_00->lock);
  acquire(lk);
  return;
}


// Function: wakeup

void wakeup(void *chan)

{
  proc *lk;
  proc *ppVar1;
  
                    /* Unresolved local var: proc * p@[???] */
  lk = proc;
  do {
    ppVar1 = myproc();
    if (lk != ppVar1) {
      acquire(&lk->lock);
      if ((lk->state == SLEEPING) && (lk->chan == chan)) {
        lk->state = RUNNABLE;
      }
      release(&lk->lock);
    }
    lk = lk + 1;
  } while (lk != (proc *)&tickslock);
  return;
}


// Function: reparent

void reparent(proc *p)

{
  proc *chan;
  proc *ppVar1;
  
                    /* Unresolved local var: proc * pp@[???] */
  ppVar1 = proc;
  do {
    chan = initproc;
    if (ppVar1->parent == p) {
      ppVar1->parent = initproc;
      wakeup(chan);
    }
    ppVar1 = ppVar1 + 1;
  } while (ppVar1 != (proc *)&tickslock);
  return;
}


// Function: kexit

void kexit(int status)

{
  file **ppfVar1;
  proc *p;
  
                    /* Unresolved local var: proc * p@[???] */
  p = myproc();
  ppfVar1 = p->ofile;
  if (initproc != p) {
    do {
      if (*ppfVar1 != (file *)0x0) {
                    /* Unresolved local var: int fd@[???]
                       Unresolved local var: file * f@[???] */
        fileclose(*ppfVar1);
        *ppfVar1 = (file *)0x0;
      }
      ppfVar1 = ppfVar1 + 1;
    } while ((inode **)ppfVar1 != &p->cwd);
    begin_op();
    iput(p->cwd);
    end_op();
    p->cwd = (inode *)0x0;
    acquire(&wait_lock);
    reparent(p);
    wakeup(p->parent);
    acquire(&p->lock);
    p->xstate = status;
    p->state = ZOMBIE;
    release(&wait_lock);
    sched();
                    /* WARNING: Subroutine does not return */
    panic("zombie exit");
  }
                    /* WARNING: Subroutine does not return */
  panic("init exiting");
}


// Function: kkill

int kkill(int pid)

{
  proc *lk;
  
                    /* Unresolved local var: proc * p@[???] */
  lk = proc;
  do {
    acquire(&lk->lock);
    if ((long)lk->pid == (ulong)(uint)pid) {
      lk->killed = 1;
      if (lk->state == SLEEPING) {
        lk->state = RUNNABLE;
      }
      release(&lk->lock);
      return 0;
    }
    release(&lk->lock);
    lk = lk + 1;
  } while (lk != (proc *)&tickslock);
  return -1;
}


// Function: setkilled

void setkilled(proc *p)

{
  acquire(&p->lock);
  p->killed = 1;
  release(&p->lock);
  return;
}


// Function: killed

int killed(proc *p)

{
  int iVar1;
  
                    /* Unresolved local var: int k@[???] */
  acquire(&p->lock);
  iVar1 = p->killed;
  release(&p->lock);
  return iVar1;
}


// Function: kwait

/* WARNING: Removing unreachable block (ram,0x800021d0) */

int kwait(uint64 addr)

{
  bool bVar1;
  proc *p;
  int iVar2;
  proc *p_00;
  
                    /* Unresolved local var: proc * pp@[???]
                       Unresolved local var: int havekids@[???]
                       Unresolved local var: int pid@[???]
                       Unresolved local var: proc * p@[???] */
  p_00 = myproc();
  acquire(&wait_lock);
  while( true ) {
    p = proc;
    bVar1 = false;
    do {
      if (p->parent == p_00) {
        acquire(&p->lock);
        if (p->state == ZOMBIE) {
          iVar2 = p->pid;
          if (addr != 0) {
            copyout(p_00->pagetable,addr,(char *)&p->xstate,4);
          }
          freeproc(p);
          release(&p->lock);
          release(&wait_lock);
          return iVar2;
        }
        release(&p->lock);
        bVar1 = true;
      }
      p = p + 1;
    } while (p != (proc *)&tickslock);
    if ((!bVar1) || (iVar2 = killed(p_00), iVar2 != 0)) break;
    sleep(p_00,&wait_lock);
  }
  release(&wait_lock);
  return -1;
}


// Function: either_copyout

int either_copyout(int user_dst,uint64 dst,void *src,uint64 len)

{
  int iVar1;
  proc *ppVar2;
  
                    /* Unresolved local var: proc * p@[???] */
  ppVar2 = myproc();
  if (user_dst == 0) {
    memmove((void *)dst,src,(uint)len);
    iVar1 = 0;
  }
  else {
    iVar1 = copyout(ppVar2->pagetable,dst,src,len);
  }
  return iVar1;
}


// Function: either_copyin

int either_copyin(void *dst,int user_src,uint64 src,uint64 len)

{
  int iVar1;
  proc *ppVar2;
  
                    /* Unresolved local var: proc * p@[???] */
  ppVar2 = myproc();
  if (user_src == 0) {
    memmove(dst,(void *)src,(uint)len);
    iVar1 = 0;
  }
  else {
    iVar1 = copyin(ppVar2->pagetable,dst,src,len);
  }
  return iVar1;
}


// Function: procdump

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void procdump(void)

{
  long lVar1;
  undefined *puVar2;
  ulong uVar3;
  
                    /* Unresolved local var: proc * p@[???]
                       Unresolved local var: char * state@[???] */
  printf("\n");
  lVar1 = 0x8000fee0;
  do {
    uVar3 = (ulong)*(int *)(lVar1 + -0x140);
    if (uVar3 != 0) {
      puVar2 = &DAT_ram_80007200;
      if (uVar3 < 6) {
        puVar2 = *(undefined **)((long)procdump::states + ((uVar3 << 0x20) >> 0x1d));
        if (puVar2 == (undefined *)0x0) {
          puVar2 = &DAT_ram_80007200;
        }
      }
      printf("%d %s %s",(long)*(int *)(lVar1 + -0x128),puVar2);
      printf("\n");
    }
    lVar1 = lVar1 + 0x168;
  } while (lVar1 != 0x800158e0);
  return;
}


// Function: $xrv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0_zmmul1p0

void _xrv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0_zmmul1p0(undefined8 *param_1)

{
  undefined8 in_ra;
  undefined8 unaff_s0;
  undefined8 unaff_s1;
  undefined8 unaff_s2;
  undefined8 unaff_s3;
  undefined8 unaff_s4;
  undefined8 unaff_s5;
  undefined8 unaff_s6;
  undefined8 unaff_s7;
  undefined8 unaff_s8;
  undefined8 unaff_s9;
  undefined8 unaff_s10;
  undefined8 unaff_s11;
  
  *param_1 = in_ra;
  param_1[1] = register0x00002010;
  param_1[2] = unaff_s0;
  param_1[3] = unaff_s1;
  param_1[4] = unaff_s2;
  param_1[5] = unaff_s3;
  param_1[6] = unaff_s4;
  param_1[7] = unaff_s5;
  param_1[8] = unaff_s6;
  param_1[9] = unaff_s7;
  param_1[10] = unaff_s8;
  param_1[0xb] = unaff_s9;
  param_1[0xc] = unaff_s10;
  param_1[0xd] = unaff_s11;
  return;
}


// Function: trapinit

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void trapinit(void)

{
  initlock(&tickslock,"time");
  return;
}


// Function: trapinithart

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void trapinithart(void)

{
  _scounteren = _xrv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0_zmmul1p0;
  return;
}


// Function: prepare_return

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void prepare_return(void)

{
  proc *ppVar1;
  
                    /* Unresolved local var: proc * p@[DW_OP_reg10(a0)]
                       Unresolved local var: uint64 trampoline_uservec@[???]
                       Unresolved local var: ulong x@[???] */
  ppVar1 = myproc();
                    /* Unresolved local var: uint64 x@[???] */
  _scounteren = 0x3ffffff000;
                    /* Unresolved local var: uint64 x@[???] */
  ppVar1->trapframe->kernel_satp = satp;
  ppVar1->trapframe->kernel_sp = ppVar1->kstack + 0x1000;
  ppVar1->trapframe->kernel_trap = (uint64)usertrap;
                    /* Unresolved local var: uint64 x@[???] */
  ppVar1->trapframe->kernel_hartid = tp;
                    /* Unresolved local var: uint64 x@[???] */
  sstatus = sstatus & 0xfffffffffffffefd | 0x20;
  sepc = ppVar1->trapframe->epc;
  return;
}


// Function: clockintr

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void clockintr(void)

{
  int iVar1;
  
  iVar1 = cpuid();
  if (iVar1 == 0) {
    acquire(&tickslock);
    ticks = ticks + 1;
    wakeup(&ticks);
    release(&tickslock);
  }
                    /* Unresolved local var: uint64 x@[???] */
  _DAT_csreg_014d = time + 1000000;
  return;
}


// Function: devintr

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

int devintr(void)

{
  int iVar1;
  uint irq;
  ulong uVar2;
  
                    /* Unresolved local var: uint64 scause@[???] */
                    /* Unresolved local var: uint64 x@[???] */
  if (scause == -0x7ffffffffffffff7) {
                    /* Unresolved local var: int irq@[???] */
    irq = plic_claim();
    uVar2 = (ulong)irq;
    if (uVar2 == 10) {
      uartintr();
    }
    else if (uVar2 == 1) {
      virtio_disk_intr();
    }
    else {
      if (uVar2 == 0) {
        return 1;
      }
      printf("unexpected interrupt irq=%d\n",uVar2);
    }
    plic_complete(irq);
    iVar1 = 1;
  }
  else {
    iVar1 = 0;
    if (scause == -0x7ffffffffffffffb) {
      clockintr();
      iVar1 = 2;
    }
  }
  return iVar1;
}


// Function: usertrap

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint64 usertrap(void)

{
  int iVar1;
  int iVar2;
  proc *p;
  uint64 uVar3;
  
                    /* Unresolved local var: int which_dev@[???]
                       Unresolved local var: proc * p@[???]
                       Unresolved local var: uint64 satp@[???] */
                    /* Unresolved local var: uint64 x@[???] */
  if ((sstatus & 0x100) != 0) {
                    /* WARNING: Subroutine does not return */
    panic("usertrap: not from user mode");
  }
  _scounteren = _xrv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0_zmmul1p0;
  p = myproc();
                    /* Unresolved local var: uint64 x@[???] */
  p->trapframe->epc = sepc;
                    /* Unresolved local var: uint64 x@[???] */
  if (scause == 8) {
    iVar1 = killed(p);
    if (iVar1 != 0) {
      kexit(-1);
    }
    p->trapframe->epc = p->trapframe->epc + 4;
                    /* Unresolved local var: uint64 x@[???] */
    sstatus = sstatus | 2;
    syscall();
LAB_ram_80002606:
    iVar1 = killed(p);
    if (iVar1 == 0) goto LAB_ram_8000260e;
    iVar1 = 0;
LAB_ram_80002654:
    kexit(-1);
  }
  else {
    iVar1 = devintr();
    if (iVar1 == 0) {
                    /* Unresolved local var: uint64 x@[???] */
                    /* Unresolved local var: uint64 x@[???] */
                    /* Unresolved local var: uint64 x@[???] */
                    /* Unresolved local var: uint64 x@[???] */
      if (((scause != 0xf) && (scause != 0xd)) ||
         (uVar3 = vmfault(p->pagetable,stval,(uint)(scause == 0xd)), uVar3 == 0)) {
                    /* Unresolved local var: uint64 x@[???] */
        printf("usertrap(): unexpected scause 0x%lx pid=%d\n",scause,(long)p->pid);
                    /* Unresolved local var: uint64 x@[???] */
                    /* Unresolved local var: uint64 x@[???] */
        printf("            sepc=0x%lx stval=0x%lx\n",sepc,stval);
        setkilled(p);
      }
      goto LAB_ram_80002606;
    }
    iVar2 = killed(p);
    if (iVar2 != 0) goto LAB_ram_80002654;
  }
  if (iVar1 == 2) {
    yield();
  }
LAB_ram_8000260e:
  prepare_return();
  return (ulong)p->pagetable >> 0xc | 0x8000000000000000;
}


// Function: kerneltrap

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void kerneltrap(void)

{
  ulong uVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  int iVar4;
  proc *ppVar5;
  
  uVar3 = scause;
  uVar2 = sepc;
                    /* Unresolved local var: int which_dev@[???]
                       Unresolved local var: uint64 sepc@[???]
                       Unresolved local var: uint64 sstatus@[???]
                       Unresolved local var: uint64 scause@[???] */
  uVar1 = sstatus;
                    /* Unresolved local var: uint64 x@[???] */
                    /* Unresolved local var: uint64 x@[???] */
                    /* Unresolved local var: uint64 x@[???] */
  if ((sstatus & 0x100) == 0) {
                    /* WARNING: Subroutine does not return */
    panic("kerneltrap: not from supervisor mode");
  }
                    /* Unresolved local var: uint64 x@[???] */
  if ((sstatus & 2) == 0) {
    iVar4 = devintr();
    if (iVar4 != 0) {
      if ((iVar4 == 2) && (ppVar5 = myproc(), ppVar5 != (proc *)0x0)) {
        yield();
      }
      sepc = uVar2;
      sstatus = uVar1;
      return;
    }
                    /* Unresolved local var: uint64 x@[???] */
                    /* Unresolved local var: uint64 x@[???] */
    printf("scause=0x%lx sepc=0x%lx stval=0x%lx\n",uVar3,sepc,stval);
                    /* WARNING: Subroutine does not return */
    panic("kerneltrap");
  }
                    /* WARNING: Subroutine does not return */
  panic("kerneltrap: interrupts enabled");
}


// Function: argraw

uint64 argraw(int n)

{
  proc *ppVar1;
  uint64 uVar2;
  
                    /* Unresolved local var: proc * p@[???] */
  ppVar1 = myproc();
  switch(n) {
  case 0:
    uVar2 = ppVar1->trapframe->a0;
    break;
  case 1:
    uVar2 = ppVar1->trapframe->a1;
    break;
  case 2:
    uVar2 = ppVar1->trapframe->a2;
    break;
  case 3:
    uVar2 = ppVar1->trapframe->a3;
    break;
  case 4:
    uVar2 = ppVar1->trapframe->a4;
    break;
  case 5:
    uVar2 = ppVar1->trapframe->a5;
    break;
  default:
                    /* WARNING: Subroutine does not return */
    panic("argraw");
  }
  return uVar2;
}


// Function: fetchaddr

int fetchaddr(uint64 addr,uint64 *ip)

{
  int iVar1;
  proc *ppVar2;
  
                    /* Unresolved local var: proc * p@[???] */
  ppVar2 = myproc();
  if (addr < ppVar2->sz) {
    if (ppVar2->sz < addr + 8) {
      iVar1 = -1;
    }
    else {
      iVar1 = copyin(ppVar2->pagetable,(char *)ip,addr,8);
      iVar1 = -(uint)(iVar1 != 0);
    }
  }
  else {
    iVar1 = -1;
  }
  return iVar1;
}


// Function: fetchstr

/* WARNING: Removing unreachable block (ram,0x800027dc) */

int fetchstr(uint64 addr,char *buf,int max)

{
  int iVar1;
  proc *ppVar2;
  
                    /* Unresolved local var: proc * p@[???] */
  ppVar2 = myproc();
  copyinstr(ppVar2->pagetable,buf,addr,(ulong)(uint)max);
  iVar1 = strlen(buf);
  return iVar1;
}


// Function: argint

void argint(int n,int *ip)

{
  uint64 uVar1;
  
  uVar1 = argraw(n);
  *ip = (int)uVar1;
  return;
}


// Function: argaddr

void argaddr(int n,uint64 *ip)

{
  uint64 uVar1;
  
  uVar1 = argraw(n);
  *ip = uVar1;
  return;
}


// Function: argstr

int argstr(int n,char *buf,int max)

{
  int iVar1;
  uint64 local_28;
  
                    /* Unresolved local var: uint64 addr@[???] */
  argaddr(n,&local_28);
  iVar1 = fetchstr(local_28,buf,max);
  return iVar1;
}


// Function: syscall

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void syscall(void)

{
  int iVar1;
  proc *ppVar2;
  uint64 uVar3;
  trapframe *ptVar4;
  
                    /* Unresolved local var: int num@[???]
                       Unresolved local var: proc * p@[???] */
  ppVar2 = myproc();
  ptVar4 = ppVar2->trapframe;
  iVar1 = (int)ptVar4->a7;
  if ((iVar1 - 1U < 0x15) && (syscalls[iVar1] != (_func_uint64 *)0x0)) {
    uVar3 = (*syscalls[iVar1])();
    ptVar4->a0 = uVar3;
    return;
  }
  printf("%d %s: unknown sys call %d\n",(long)ppVar2->pid,ppVar2->name);
  ppVar2->trapframe->a0 = 0xffffffffffffffff;
  return;
}


// Function: sys_exit

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint64 sys_exit(void)

{
  int local_14;
  
                    /* Unresolved local var: int n@[???] */
  argint(0,&local_14);
  kexit(local_14);
  return 0;
}


// Function: sys_getpid

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint64 sys_getpid(void)

{
  proc *ppVar1;
  
  ppVar1 = myproc();
  return (long)ppVar1->pid;
}


// Function: sys_fork

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint64 sys_fork(void)

{
  uint uVar1;
  
  uVar1 = kfork();
  return (ulong)uVar1;
}


// Function: sys_wait

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint64 sys_wait(void)

{
  uint uVar1;
  uint64 local_18;
  
                    /* Unresolved local var: uint64 p@[???] */
  argaddr(0,&local_18);
  uVar1 = kwait(local_18);
  return (ulong)uVar1;
}


// Function: sys_sbrk

/* WARNING: Removing unreachable block (ram,0x8000298c) */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint64 sys_sbrk(void)

{
  ulong uVar1;
  proc *ppVar2;
  ulong uVar3;
  int local_28;
  int local_24 [3];
  
                    /* Unresolved local var: uint64 addr@[???]
                       Unresolved local var: int t@[???]
                       Unresolved local var: int n@[???] */
  argint(0,&local_28);
  argint(1,local_24);
  ppVar2 = myproc();
  uVar1 = ppVar2->sz;
  if ((local_24[0] == 1) || ((long)local_28 < 0)) {
    growproc(local_28);
  }
  else {
    uVar3 = (long)local_28 + uVar1;
    if (uVar3 < uVar1) {
      uVar1 = 0xffffffffffffffff;
    }
    else if (uVar3 < 0x3fffffe001) {
      ppVar2 = myproc();
      ppVar2->sz = ppVar2->sz + (long)local_28;
    }
    else {
      uVar1 = 0xffffffffffffffff;
    }
  }
  return uVar1;
}


// Function: sys_pause

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint64 sys_pause(void)

{
  uint uVar1;
  int iVar2;
  proc *p;
  uint local_34 [3];
  
                    /* Unresolved local var: int n@[???]
                       Unresolved local var: uint ticks0@[???] */
  argint(0,(int *)local_34);
  if ((int)local_34[0] < 0) {
    local_34[0] = 0;
  }
  acquire(&tickslock);
  uVar1 = ticks;
  if (local_34[0] != 0) {
    do {
      p = myproc();
      iVar2 = killed(p);
      if (iVar2 != 0) {
        release(&tickslock);
        return 0xffffffffffffffff;
      }
      sleep(&ticks,&tickslock);
    } while (ticks - uVar1 < local_34[0]);
  }
  release(&tickslock);
  return 0;
}


// Function: sys_kill

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint64 sys_kill(void)

{
  uint uVar1;
  int local_14;
  
                    /* Unresolved local var: int pid@[???] */
  argint(0,&local_14);
  uVar1 = kkill(local_14);
  return (ulong)uVar1;
}


// Function: sys_uptime

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint64 sys_uptime(void)

{
  uint uVar1;
  
                    /* Unresolved local var: uint xticks@[???] */
  acquire(&tickslock);
  uVar1 = ticks;
  release(&tickslock);
  return (ulong)uVar1;
}


// Function: binit

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void binit(void)

{
  buf *pbVar1;
  buf *pbVar2;
  
                    /* Unresolved local var: buf * b@[???] */
  initlock(&bcache.lock,"bcache");
  bcache.head.prev = &bcache.head;
  bcache.head.next = &bcache.head;
  pbVar1 = bcache.buf;
  do {
    pbVar2 = pbVar1;
    pbVar2->next = bcache.head.next;
    pbVar2->prev = &bcache.head;
    initsleeplock(&pbVar2->lock,"buffer");
    (bcache.head.next)->prev = pbVar2;
    bcache.head.next = pbVar2;
    pbVar1 = pbVar2 + 1;
  } while (pbVar2 + 1 != &bcache.head);
  return;
}


// Function: bread

buf * bread(uint dev,uint blockno)

{
  buf **ppbVar1;
  buf *b;
  
                    /* Unresolved local var: buf * b@[???] */
                    /* Unresolved local var: buf * b@[???] */
  acquire(&bcache.lock);
  b = bcache.head.next;
  if (bcache.head.next != &bcache.head) {
    do {
      if (((long)(int)b->dev == (ulong)dev) && ((long)(int)b->blockno == (ulong)blockno)) {
        b->refcnt = b->refcnt + 1;
        release(&bcache.lock);
        acquiresleep(&b->lock);
        goto LAB_ram_80002bce;
      }
      ppbVar1 = &b->next;
      b = *ppbVar1;
    } while (*ppbVar1 != &bcache.head);
  }
  b = bcache.head.prev;
  if (bcache.head.prev != &bcache.head) {
    do {
      if (b->refcnt == 0) {
        b->dev = dev;
        b->blockno = blockno;
        b->valid = 0;
        b->refcnt = 1;
        release(&bcache.lock);
        acquiresleep(&b->lock);
LAB_ram_80002bce:
        if (b->valid == 0) {
          virtio_disk_rw(b,0);
          b->valid = 1;
        }
        return b;
      }
      ppbVar1 = &b->prev;
      b = *ppbVar1;
    } while (*ppbVar1 != &bcache.head);
  }
                    /* WARNING: Subroutine does not return */
  panic("bget: no buffers");
}


// Function: bwrite

void bwrite(buf *b)

{
  int iVar1;
  
  iVar1 = holdingsleep(&b->lock);
  if (iVar1 != 0) {
    virtio_disk_rw(b,1);
    return;
  }
                    /* WARNING: Subroutine does not return */
  panic("bwrite");
}


// Function: brelse

void brelse(buf *b)

{
  uint uVar1;
  int iVar2;
  buf *pbVar3;
  
  iVar2 = holdingsleep(&b->lock);
  if (iVar2 != 0) {
    releasesleep(&b->lock);
    acquire(&bcache.lock);
    uVar1 = b->refcnt - 1;
    b->refcnt = uVar1;
    if (uVar1 == 0) {
      pbVar3 = b->prev;
      b->next->prev = pbVar3;
      pbVar3->next = b->next;
      b->next = bcache.head.next;
      b->prev = &bcache.head;
      (bcache.head.next)->prev = b;
      bcache.head.next = b;
    }
    release(&bcache.lock);
    return;
  }
                    /* WARNING: Subroutine does not return */
  panic("brelse");
}


// Function: bpin

void bpin(buf *b)

{
  acquire(&bcache.lock);
  b->refcnt = b->refcnt + 1;
  release(&bcache.lock);
  return;
}


// Function: bunpin

void bunpin(buf *b)

{
  acquire(&bcache.lock);
  b->refcnt = b->refcnt - 1;
  release(&bcache.lock);
  return;
}


// Function: bfree

void bfree(int dev,uint b)

{
  uint uVar1;
  ulong uVar2;
  buf *b_00;
  
                    /* Unresolved local var: buf * bp@[???]
                       Unresolved local var: int bi@[???]
                       Unresolved local var: int m@[???] */
  b_00 = bread(dev,(b >> 0xd) + sb.bmapstart);
  uVar1 = 1 << ((ulong)b & 7);
  uVar2 = ((ulong)b << 0x33) >> 0x36;
  if ((uVar1 & b_00->data[uVar2]) != 0) {
    b_00->data[uVar2] = b_00->data[uVar2] & ~(byte)uVar1;
    log_write(b_00);
    brelse(b_00);
    return;
  }
                    /* WARNING: Subroutine does not return */
  panic("freeing free block");
}


// Function: balloc

uint balloc(uint dev)

{
  uint uVar1;
  int iVar2;
  uint blockno;
  buf *pbVar3;
  int iVar4;
  ulong uVar5;
  uint uVar6;
  
                    /* Unresolved local var: int b@[???]
                       Unresolved local var: int bi@[???]
                       Unresolved local var: int m@[???]
                       Unresolved local var: buf * bp@[???] */
  if (sb.size != 0) {
    uVar6 = 0;
    do {
      pbVar3 = bread(dev,sb.bmapstart + ((int)(((uint)((int)uVar6 >> 0x1f) >> 0x13) + uVar6) >> 0xd)
                    );
      uVar5 = 0;
      blockno = uVar6;
      do {
        if (sb.size <= blockno) break;
        uVar1 = 1 << (uVar5 & 7);
        iVar4 = (int)uVar5;
        iVar2 = (int)(((uint)(iVar4 >> 0x1f) >> 0x1d) + iVar4) >> 3;
        if ((uVar1 & pbVar3->data[iVar2]) == 0) {
          pbVar3->data[iVar2] = pbVar3->data[iVar2] | (byte)uVar1;
          log_write(pbVar3);
          brelse(pbVar3);
                    /* Unresolved local var: buf * bp@[???] */
          pbVar3 = bread(dev,blockno);
          memset(pbVar3->data,0,0x400);
          log_write(pbVar3);
          brelse(pbVar3);
          return blockno;
        }
        uVar5 = (ulong)(iVar4 + 1);
        blockno = blockno + 1;
      } while (uVar5 != 0x2000);
      brelse(pbVar3);
      uVar6 = uVar6 + 0x2000;
    } while (uVar6 < sb.size);
  }
  printf("balloc: out of blocks\n");
  return 0;
}


// Function: bmap

uint bmap(inode *ip,uint bn)

{
  uint uVar1;
  buf *b;
  ulong uVar2;
  
                    /* Unresolved local var: uint addr@[???]
                       Unresolved local var: uint * a@[???]
                       Unresolved local var: buf * bp@[???] */
  if (bn < 0xc) {
    uVar2 = ((ulong)bn << 0x20) >> 0x1e;
    uVar1 = *(uint *)((long)ip->addrs + uVar2);
    if ((uVar1 == 0) && (uVar1 = balloc(ip->dev), uVar1 != 0)) {
      *(uint *)((long)ip->addrs + uVar2) = uVar1;
    }
  }
  else {
    if (0xff < bn - 0xc) {
                    /* WARNING: Subroutine does not return */
      panic("bmap: out of range");
    }
    uVar1 = ip->addrs[0xc];
    if (uVar1 == 0) {
      uVar1 = balloc(ip->dev);
      if (uVar1 == 0) {
        return 0;
      }
      ip->addrs[0xc] = uVar1;
    }
    b = bread(ip->dev,uVar1);
    uVar1 = *(uint *)(b->data + ((ulong)((long)(int)(bn - 0xc) << 0x20) >> 0x1e));
    if ((uVar1 == 0) && (uVar1 = balloc(ip->dev), uVar1 != 0)) {
      *(uint *)(b->data + ((ulong)((long)(int)(bn - 0xc) << 0x20) >> 0x1e)) = uVar1;
      log_write(b);
    }
    brelse(b);
  }
  return uVar1;
}


// Function: iget

inode * iget(uint dev,uint inum)

{
  int iVar1;
  log *plVar2;
  log *plVar3;
  
                    /* Unresolved local var: inode * ip@[???]
                       Unresolved local var: inode * empty@[???] */
  acquire(&itable.lock);
  plVar3 = (log *)0x0;
  plVar2 = (log *)itable.inode;
  do {
    iVar1 = *(int *)&(plVar2->lock).name;
    if (((0 < iVar1) && ((long)(int)(plVar2->lock).locked == (ulong)dev)) &&
       ((long)(int)*(uint *)&(plVar2->lock).field_0x4 == (ulong)inum)) {
      *(int *)&(plVar2->lock).name = iVar1 + 1;
      release(&itable.lock);
      return (inode *)plVar2;
    }
    if ((plVar3 == (log *)0x0) && (iVar1 == 0)) {
      plVar3 = plVar2;
    }
    plVar2 = (log *)((plVar2->lh).block + 0x17);
  } while (plVar2 != &log);
  if (plVar3 != (log *)0x0) {
    (plVar3->lock).locked = dev;
    *(uint *)&(plVar3->lock).field_0x4 = inum;
    *(int *)&(plVar3->lock).name = 1;
    (plVar3->lh).block[5] = 0;
    release(&itable.lock);
    return (inode *)plVar3;
  }
                    /* WARNING: Subroutine does not return */
  panic("iget: no inodes");
}


// Function: iinit

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void iinit(void)

{
  sleeplock *lk;
  
                    /* Unresolved local var: int i@[???] */
  initlock(&itable.lock,"itable");
  lk = &itable.inode[0].lock;
  do {
    initsleeplock(lk,"inode");
    lk = (sleeplock *)&lk[2].pid;
  } while (lk != (sleeplock *)&log.lock.cpu);
  return;
}


// Function: ialloc

inode * ialloc(uint dev,short type)

{
  buf *b;
  inode *piVar1;
  ulong uVar2;
  uchar *dst;
  
                    /* Unresolved local var: int inum@[???]
                       Unresolved local var: buf * bp@[???]
                       Unresolved local var: dinode * dip@[???] */
  if (1 < sb.ninodes) {
    uVar2 = 1;
    do {
      b = bread(dev,(int)(uVar2 >> 4) + sb.inodestart);
      dst = b->data + (uVar2 & 0xf) * 0x40;
      if (*(short *)dst == 0) {
        memset(dst,0,0x40);
        *(short *)dst = type;
        log_write(b);
        brelse(b);
        piVar1 = iget(dev,(uint)uVar2);
        return piVar1;
      }
      brelse(b);
      uVar2 = uVar2 + 1;
    } while ((uint)uVar2 < sb.ninodes);
  }
  printf("ialloc: no inodes\n");
  return (inode *)0x0;
}


// Function: iupdate

void iupdate(inode *ip)

{
  buf *b;
  uchar *puVar1;
  
                    /* Unresolved local var: buf * bp@[???]
                       Unresolved local var: dinode * dip@[???] */
  b = bread(ip->dev,sb.inodestart + (ip->inum >> 4));
  puVar1 = b->data + ((long)(int)ip->inum & 0xfU) * 0x40;
  *(short *)puVar1 = ip->type;
  *(short *)(puVar1 + 2) = ip->major;
  *(short *)(puVar1 + 4) = ip->minor;
  *(short *)(puVar1 + 6) = ip->nlink;
  *(uint *)(puVar1 + 8) = ip->size;
  memmove(puVar1 + 0xc,ip->addrs,0x34);
  log_write(b);
  brelse(b);
  return;
}


// Function: idup

inode * idup(inode *ip)

{
  acquire(&itable.lock);
  ip->ref = ip->ref + 1;
  release(&itable.lock);
  return ip;
}


// Function: ilock

void ilock(inode *ip)

{
  buf *b;
  uchar *puVar1;
  
                    /* Unresolved local var: buf * bp@[???]
                       Unresolved local var: dinode * dip@[???] */
  if ((ip != (inode *)0x0) && (0 < ip->ref)) {
    acquiresleep(&ip->lock);
    if (ip->valid == 0) {
      b = bread(ip->dev,sb.inodestart + (ip->inum >> 4));
      puVar1 = b->data + ((long)(int)ip->inum & 0xfU) * 0x40;
      ip->type = *(short *)puVar1;
      ip->major = *(short *)(puVar1 + 2);
      ip->minor = *(short *)(puVar1 + 4);
      ip->nlink = *(short *)(puVar1 + 6);
      ip->size = *(uint *)(puVar1 + 8);
      memmove(ip->addrs,puVar1 + 0xc,0x34);
      brelse(b);
      ip->valid = 1;
      if (ip->type == 0) {
                    /* WARNING: Subroutine does not return */
        panic("ilock: no type");
      }
    }
    return;
  }
                    /* WARNING: Subroutine does not return */
  panic("ilock");
}


// Function: iunlock

void iunlock(inode *ip)

{
  int iVar1;
  
  if (ip != (inode *)0x0) {
    iVar1 = holdingsleep(&ip->lock);
    if ((iVar1 != 0) && (0 < ip->ref)) {
      releasesleep(&ip->lock);
      return;
    }
  }
                    /* WARNING: Subroutine does not return */
  panic("iunlock");
}


// Function: itrunc

void itrunc(inode *ip)

{
  uint *puVar1;
  uchar *puVar2;
  buf *b;
  
                    /* Unresolved local var: int i@[???]
                       Unresolved local var: int j@[???]
                       Unresolved local var: buf * bp@[???]
                       Unresolved local var: uint * a@[???] */
  puVar1 = ip->addrs;
  do {
    if (*puVar1 != 0) {
      bfree(ip->dev,*puVar1);
      *puVar1 = 0;
    }
    puVar1 = puVar1 + 1;
  } while (puVar1 != ip->addrs + 0xc);
  if (ip->addrs[0xc] != 0) {
    b = bread(ip->dev,ip->addrs[0xc]);
    puVar2 = b->data;
    do {
      if (*(uint *)puVar2 != 0) {
        bfree(ip->dev,*(uint *)puVar2);
      }
      puVar2 = puVar2 + 4;
    } while ((buf *)puVar2 != b + 1);
    brelse(b);
    bfree(ip->dev,ip->addrs[0xc]);
    ip->addrs[0xc] = 0;
  }
  ip->size = 0;
  iupdate(ip);
  return;
}


// Function: iput

void iput(inode *ip)

{
  acquire(&itable.lock);
  if (((ip->ref == 1) && (ip->valid != 0)) && (ip->nlink == 0)) {
    acquiresleep(&ip->lock);
    release(&itable.lock);
    itrunc(ip);
    ip->type = 0;
    iupdate(ip);
    ip->valid = 0;
    releasesleep(&ip->lock);
    acquire(&itable.lock);
  }
  ip->ref = ip->ref + -1;
  release(&itable.lock);
  return;
}


// Function: iunlockput

void iunlockput(inode *ip)

{
  iunlock(ip);
  iput(ip);
  return;
}


// Function: ireclaim

void ireclaim(int dev)

{
  uint inum;
  ulong uVar1;
  inode *ip;
  buf *b;
  
                    /* Unresolved local var: int inum@[???] */
  if (1 < sb.ninodes) {
    uVar1 = 1;
                    /* Unresolved local var: inode * ip@[???]
                       Unresolved local var: buf * bp@[???]
                       Unresolved local var: dinode * dip@[???] */
    do {
      inum = (uint)uVar1;
      b = bread(dev,(int)(uVar1 >> 4) + sb.inodestart);
      if ((*(short *)(b->data + ((long)(int)inum & 0xfU) * 0x40) == 0) ||
         (*(short *)(b->data + ((long)(int)inum & 0xfU) * 0x40 + 6) != 0)) {
        brelse(b);
      }
      else {
        printf("ireclaim: orphaned inode %d\n",(long)(int)inum);
        ip = iget(dev,inum);
        brelse(b);
        if (ip != (inode *)0x0) {
          begin_op();
          ilock(ip);
          iunlock(ip);
          iput(ip);
          end_op();
        }
      }
      uVar1 = uVar1 + 1;
    } while ((uint)uVar1 < sb.ninodes);
    return;
  }
  return;
}


// Function: fsinit

void fsinit(int dev)

{
  buf *b;
  
                    /* Unresolved local var: buf * bp@[???] */
  b = bread(dev,1);
  memmove(&sb,b->data,0x20);
  brelse(b);
  if (sb.magic == 0x10203040) {
    initlog(dev,&sb);
    ireclaim(dev);
    return;
  }
                    /* WARNING: Subroutine does not return */
  panic("invalid file system");
}


// Function: stati

void stati(inode *ip,stat *st)

{
  st->dev = ip->dev;
  st->ino = ip->inum;
  st->type = ip->type;
  st->nlink = ip->nlink;
  st->size = (ulong)ip->size;
  return;
}


// Function: readi

int readi(inode *ip,int user_dst,uint64 dst,uint off,uint n)

{
  uint uVar1;
  ulong uVar2;
  uint uVar3;
  uint uVar4;
  buf *b;
  int iVar5;
  ulong uVar6;
  ulong uVar7;
  
  uVar7 = (ulong)n;
  uVar2 = (ulong)off;
                    /* Unresolved local var: uint tot@[???]
                       Unresolved local var: uint m@[???]
                       Unresolved local var: buf * bp@[???] */
  uVar4 = ip->size;
  if ((ulong)(long)(int)uVar4 < uVar2) {
    return 0;
  }
  iVar5 = 0;
  if (uVar2 <= (ulong)(long)(int)(n + off)) {
    if ((ulong)(long)(int)uVar4 < (ulong)(long)(int)(n + off)) {
      uVar7 = (ulong)(int)(uVar4 - off);
    }
    if (uVar7 == 0) {
      iVar5 = 0;
    }
    else {
      uVar6 = 0;
                    /* Unresolved local var: uint addr@[???] */
      do {
        iVar5 = (int)uVar6;
        uVar4 = bmap(ip,(uint)uVar2 >> 10);
        if (uVar4 == 0) {
          return iVar5;
        }
        b = bread(ip->dev,uVar4);
        uVar1 = 0x400 - (int)(uVar2 & 0x3ff);
        uVar3 = (int)uVar7 - iVar5;
        if (uVar3 < uVar1) {
          uVar1 = uVar3;
        }
        uVar3 = either_copyout(user_dst,dst,b->data + (uVar2 & 0x3ff),(ulong)uVar1);
        if ((ulong)uVar3 == 0xffffffffffffffff) {
          brelse(b);
          return -1;
        }
        brelse(b);
        iVar5 = uVar1 + iVar5;
        uVar6 = (ulong)iVar5;
        uVar2 = (ulong)(int)(uVar1 + (uint)uVar2);
        dst = dst + uVar1;
      } while (uVar6 < uVar7);
    }
  }
  return iVar5;
}


// Function: writei

int writei(inode *ip,int user_src,uint64 src,uint off,uint n)

{
  uint uVar1;
  uint uVar2;
  uint blockno;
  buf *b;
  ulong uVar3;
  uint uVar4;
  ulong uVar5;
  
  uVar3 = (ulong)off;
                    /* Unresolved local var: uint tot@[???]
                       Unresolved local var: uint m@[???]
                       Unresolved local var: buf * bp@[???] */
  if ((ulong)(long)(int)ip->size < uVar3) {
    return -1;
  }
  if ((ulong)(long)(int)(off + n) < uVar3) {
    n = 0xffffffff;
  }
  else if ((ulong)(long)(int)(off + n) < 0x43001) {
    if ((ulong)n != 0) {
      uVar5 = 0;
                    /* Unresolved local var: uint addr@[???] */
      do {
        uVar4 = (uint)uVar5;
        blockno = bmap(ip,(uint)uVar3 >> 10);
        if (blockno == 0) break;
        b = bread(ip->dev,blockno);
        uVar1 = 0x400 - (int)(uVar3 & 0x3ff);
        if (n - uVar4 < uVar1) {
          uVar1 = n - uVar4;
        }
        uVar2 = either_copyin(b->data + (uVar3 & 0x3ff),user_src,src,(ulong)uVar1);
        if ((ulong)uVar2 == 0xffffffffffffffff) {
          brelse(b);
          break;
        }
        log_write(b);
        brelse(b);
        uVar5 = (ulong)(int)(uVar1 + uVar4);
        uVar3 = (ulong)(int)(uVar1 + (uint)uVar3);
        src = src + uVar1;
        uVar4 = uVar1 + uVar4;
      } while (uVar5 < n);
      n = uVar4;
      if ((ulong)(long)(int)ip->size < uVar3) {
        ip->size = (uint)uVar3;
      }
    }
    iupdate(ip);
  }
  else {
    n = 0xffffffff;
  }
  return n;
}


// Function: namecmp

int namecmp(char *s,char *t)

{
  int iVar1;
  
  iVar1 = strncmp(s,t,0xe);
  return iVar1;
}


// Function: dirlookup

inode * dirlookup(inode *dp,char *name,uint *poff)

{
  uint off;
  int iVar1;
  inode *piVar2;
  ushort local_40;
  char acStack_3e [14];
  
                    /* Unresolved local var: uint off@[???]
                       Unresolved local var: uint inum@[???]
                       Unresolved local var: dirent de@[???] */
  if (dp->type != 1) {
                    /* WARNING: Subroutine does not return */
    panic("dirlookup not DIR");
  }
  off = 0;
  if (dp->size != 0) {
    do {
      iVar1 = readi(dp,0,(uint64)&local_40,off,0x10);
      if (iVar1 != 0x10) {
                    /* WARNING: Subroutine does not return */
        panic("dirlookup read");
      }
      if ((local_40 != 0) && (iVar1 = namecmp(name,acStack_3e), iVar1 == 0)) {
        if (poff != (uint *)0x0) {
          *poff = off;
        }
        piVar2 = iget(dp->dev,(uint)local_40);
        return piVar2;
      }
      off = off + 0x10;
    } while (off < dp->size);
  }
  return (inode *)0x0;
}


// Function: namex

inode * namex(char *path,int nameiparent,char *name)

{
  proc *ppVar1;
  inode *ip;
  inode *piVar2;
  uint n;
  char cVar3;
  char *pcVar4;
  long lVar5;
  
                    /* Unresolved local var: inode * ip@[???]
                       Unresolved local var: inode * next@[???] */
  if (*path == '/') {
    ip = iget(1,1);
  }
  else {
    ppVar1 = myproc();
    ip = idup(ppVar1->cwd);
  }
  do {
    cVar3 = *path;
    while (cVar3 == '/') {
      path = path + 1;
      cVar3 = *path;
    }
    if (cVar3 == '\0') {
      if (nameiparent == 0) {
        return ip;
      }
      iput(ip);
      return (inode *)0x0;
    }
    cVar3 = *path;
    lVar5 = 0;
    n = 0;
    pcVar4 = path;
    if (cVar3 == '/') {
LAB_ram_80003940:
      memmove(name,path,n);
      name[lVar5] = '\0';
    }
    else {
      do {
        if (cVar3 == '\0') break;
        pcVar4 = pcVar4 + 1;
        cVar3 = *pcVar4;
      } while (cVar3 != '/');
      n = (int)pcVar4 - (int)path;
      lVar5 = (long)(int)n;
      if (lVar5 < 0xe) goto LAB_ram_80003940;
      memmove(name,path,0xe);
    }
    cVar3 = *pcVar4;
    path = pcVar4;
    while (cVar3 == '/') {
      path = path + 1;
      cVar3 = *path;
    }
    ilock(ip);
    if (ip->type != 1) {
      iunlockput(ip);
      return (inode *)0x0;
    }
    if ((nameiparent != 0) && (*path == '\0')) {
      iunlock(ip);
      return ip;
    }
    piVar2 = dirlookup(ip,name,(uint *)0x0);
    if (piVar2 == (inode *)0x0) {
      iunlockput(ip);
      return (inode *)0x0;
    }
    iunlockput(ip);
    ip = piVar2;
  } while( true );
}


// Function: dirlink

int dirlink(inode *dp,char *name,uint inum)

{
  uint off;
  int iVar1;
  inode *ip;
  short local_40;
  char acStack_3e [14];
  
                    /* Unresolved local var: int off@[???]
                       Unresolved local var: dirent de@[???]
                       Unresolved local var: inode * ip@[???] */
  ip = dirlookup(dp,name,(uint *)0x0);
  if (ip == (inode *)0x0) {
    off = 0;
    if (dp->size != 0) {
      off = 0;
      do {
        iVar1 = readi(dp,0,(uint64)&local_40,off,0x10);
        if (iVar1 != 0x10) {
                    /* WARNING: Subroutine does not return */
          panic("dirlink read");
        }
      } while ((local_40 != 0) && (off = off + 0x10, off < dp->size));
    }
    strncpy(acStack_3e,name,0xe);
    local_40 = (short)inum;
    iVar1 = writei(dp,0,(uint64)&local_40,off,0x10);
    iVar1 = -(uint)(iVar1 != 0x10);
  }
  else {
    iput(ip);
    iVar1 = -1;
  }
  return iVar1;
}


// Function: namei

inode * namei(char *path)

{
  inode *piVar1;
  char acStack_20 [16];
  
                    /* Unresolved local var: char[14] name@[???] */
  piVar1 = namex(path,0,acStack_20);
  return piVar1;
}


// Function: nameiparent

inode * nameiparent(char *path,char *name)

{
  inode *piVar1;
  
  piVar1 = namex(path,1,name);
  return piVar1;
}


// Function: write_head

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void write_head(void)

{
  buf *b;
  long lVar1;
  int *piVar2;
  buf *pbVar3;
  
                    /* Unresolved local var: buf * buf@[???]
                       Unresolved local var: logheader * hb@[???]
                       Unresolved local var: int i@[???] */
  b = bread(log.dev,log.start);
  lVar1 = (long)log.lh.n;
  *(int *)b->data = log.lh.n;
  if (0 < lVar1) {
    piVar2 = log.lh.block;
    pbVar3 = b;
    do {
      *(int *)(pbVar3->data + 4) = *piVar2;
      piVar2 = piVar2 + 1;
      pbVar3 = (buf *)&pbVar3->disk;
    } while (pbVar3 != (buf *)(b->data + lVar1 * 4 + -0x58));
  }
  bwrite(b);
  brelse(b);
  return;
}


// Function: install_trans

void install_trans(int recovering)

{
  buf *b;
  buf *b_00;
  long lVar1;
  int *piVar2;
  
                    /* Unresolved local var: int tail@[???] */
  if (0 < log.lh.n) {
    piVar2 = log.lh.block;
    lVar1 = 0;
                    /* Unresolved local var: buf * lbuf@[???]
                       Unresolved local var: buf * dbuf@[???] */
    do {
      if (recovering != 0) {
        printf("recovering tail %d dst %d\n",lVar1,(long)*piVar2);
      }
      b = bread(log.dev,log.start + (int)lVar1 + 1);
      b_00 = bread(log.dev,*piVar2);
      memmove(b_00->data,b->data,0x400);
      bwrite(b_00);
      if (recovering == 0) {
        bunpin(b_00);
      }
      brelse(b);
      brelse(b_00);
      lVar1 = (long)((int)lVar1 + 1);
      piVar2 = piVar2 + 1;
    } while (lVar1 < log.lh.n);
    return;
  }
  return;
}


// Function: initlog

void initlog(int dev,superblock *sb)

{
  buf *b;
  long lVar1;
  int *piVar2;
  buf *pbVar3;
  
  initlock(&log.lock,"log");
  log.start = sb->logstart;
  log.dev = dev;
                    /* Unresolved local var: buf * buf@[???]
                       Unresolved local var: logheader * lh@[???]
                       Unresolved local var: int i@[???] */
  b = bread(dev,log.start);
  log.lh.n = *(int *)b->data;
  lVar1 = (long)log.lh.n;
  if (0 < lVar1) {
    piVar2 = log.lh.block;
    pbVar3 = b;
    do {
      *piVar2 = *(int *)(pbVar3->data + 4);
      pbVar3 = (buf *)&pbVar3->disk;
      piVar2 = piVar2 + 1;
    } while (pbVar3 != (buf *)(b->data + lVar1 * 4 + -0x58));
  }
  brelse(b);
  install_trans(1);
  log.lh.n = 0;
  write_head();
  return;
}


// Function: begin_op

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void begin_op(void)

{
  acquire(&log.lock);
  while( true ) {
    while (log.committing != 0) {
      sleep(&log,&log.lock);
    }
    if ((log.outstanding + 1) * 10 + log.lh.n < 0x1f) break;
    sleep(&log,&log.lock);
  }
  log.outstanding = log.outstanding + 1;
  release(&log.lock);
  return;
}


// Function: end_op

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void end_op(void)

{
  buf *b;
  buf *b_00;
  int iVar1;
  int *piVar2;
  
                    /* Unresolved local var: int do_commit@[???] */
  acquire(&log.lock);
  log.outstanding = log.outstanding + -1;
  if (log.committing == 0) {
    if (log.outstanding == 0) {
      log.committing = 1;
      release(&log.lock);
      if (0 < log.lh.n) {
        piVar2 = log.lh.block;
                    /* Unresolved local var: int tail@[???] */
        iVar1 = 0;
                    /* Unresolved local var: buf * to@[???]
                       Unresolved local var: buf * from@[???] */
        do {
          b = bread(log.dev,log.start + iVar1 + 1);
          b_00 = bread(log.dev,*piVar2);
          memmove(b->data,b_00->data,0x400);
          bwrite(b);
          brelse(b_00);
          brelse(b);
          iVar1 = iVar1 + 1;
          piVar2 = piVar2 + 1;
        } while (iVar1 < log.lh.n);
        write_head();
        install_trans(0);
        log.lh.n = 0;
        write_head();
      }
      acquire(&log.lock);
      log.committing = 0;
      wakeup(&log);
      release(&log.lock);
    }
    else {
      wakeup(&log);
      release(&log.lock);
    }
    return;
  }
                    /* WARNING: Subroutine does not return */
  panic("log.committing");
}


// Function: log_write

void log_write(buf *b)

{
  long lVar1;
  int *piVar2;
  long lVar3;
  
                    /* Unresolved local var: int i@[???] */
  acquire(&log.lock);
  lVar1 = (long)log.lh.n;
  if (0x1d < lVar1) {
                    /* WARNING: Subroutine does not return */
    panic("too big a transaction");
  }
  if (log.outstanding < 1) {
                    /* WARNING: Subroutine does not return */
    panic("log_write outside of trans");
  }
  lVar3 = 0;
  if (lVar1 < 1) {
LAB_ram_80003de6:
    log.lh.block[lVar3] = b->blockno;
    if (lVar1 != lVar3) goto LAB_ram_80003dfe;
  }
  else {
    piVar2 = log.lh.block;
    lVar3 = 0;
    do {
      if (*piVar2 == b->blockno) goto LAB_ram_80003de6;
      lVar3 = (long)((int)lVar3 + 1);
      piVar2 = piVar2 + 1;
    } while (lVar1 != lVar3);
    log.lh.block[lVar1] = b->blockno;
  }
  bpin(b);
  log.lh.n = log.lh.n + 1;
LAB_ram_80003dfe:
  release(&log.lock);
  return;
}


// Function: initsleeplock

void initsleeplock(sleeplock *lk,char *name)

{
  initlock(&lk->lk,"sleep lock");
  lk->name = name;
  lk->locked = 0;
  lk->pid = 0;
  return;
}


// Function: acquiresleep

void acquiresleep(sleeplock *lk)

{
  uint uVar1;
  proc *ppVar2;
  spinlock *lk_00;
  
  lk_00 = &lk->lk;
  acquire(lk_00);
  uVar1 = lk->locked;
  while (uVar1 != 0) {
    sleep(lk,lk_00);
    uVar1 = lk->locked;
  }
  lk->locked = 1;
  ppVar2 = myproc();
  lk->pid = ppVar2->pid;
  release(lk_00);
  return;
}


// Function: releasesleep

void releasesleep(sleeplock *lk)

{
  acquire(&lk->lk);
  lk->locked = 0;
  lk->pid = 0;
  wakeup(lk);
  release(&lk->lk);
  return;
}


// Function: holdingsleep

int holdingsleep(sleeplock *lk)

{
  int iVar1;
  uint uVar2;
  proc *ppVar3;
  
                    /* Unresolved local var: int r@[???] */
  acquire(&lk->lk);
  if (lk->locked == 0) {
    uVar2 = 0;
  }
  else {
    iVar1 = lk->pid;
    ppVar3 = myproc();
    uVar2 = (uint)(ppVar3->pid == iVar1);
  }
  release(&lk->lk);
  return uVar2;
}


// Function: fileinit

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void fileinit(void)

{
  initlock(&ftable.lock,"ftable");
  return;
}


// Function: filealloc

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

file * filealloc(void)

{
  file *pfVar1;
  
                    /* Unresolved local var: file * f@[???] */
  acquire(&ftable.lock);
  pfVar1 = ftable.file;
  do {
    if (pfVar1->ref == 0) {
      pfVar1->ref = 1;
      release(&ftable.lock);
      return pfVar1;
    }
    pfVar1 = pfVar1 + 1;
  } while ((disk *)pfVar1 != &disk);
  release(&ftable.lock);
  return (file *)0x0;
}


// Function: filedup

file * filedup(file *f)

{
  acquire(&ftable.lock);
  if (0 < f->ref) {
    f->ref = f->ref + 1;
    release(&ftable.lock);
    return f;
  }
                    /* WARNING: Subroutine does not return */
  panic("filedup");
}


// Function: fileclose

void fileclose(file *f)

{
  byte bVar1;
  anon_enum_32 aVar2;
  int iVar3;
  inode *ip;
  pipe *pi;
  
                    /* Unresolved local var: file ff@[???] */
  acquire(&ftable.lock);
  if (f->ref < 1) {
                    /* WARNING: Subroutine does not return */
    panic("fileclose");
  }
  iVar3 = f->ref + -1;
  f->ref = iVar3;
  if (iVar3 < 1) {
    aVar2 = f->type;
    bVar1 = f->writable;
    pi = f->pipe;
    ip = f->ip;
    f->ref = 0;
    f->type = FD_NONE;
    release(&ftable.lock);
    if (aVar2 == FD_PIPE) {
      pipeclose(pi,(uint)bVar1);
    }
    else if (aVar2 - FD_INODE < 2) {
      begin_op();
      iput(ip);
      end_op();
    }
  }
  else {
    release(&ftable.lock);
  }
  return;
}


// Function: filestat

int filestat(file *f,uint64 addr)

{
  int iVar1;
  proc *ppVar2;
  stat sStack_48;
  
                    /* Unresolved local var: proc * p@[???]
                       Unresolved local var: stat st@[???] */
  ppVar2 = myproc();
  if (f->type - FD_INODE < 2) {
    ilock(f->ip);
    stati(f->ip,&sStack_48);
    iunlock(f->ip);
    iVar1 = copyout(ppVar2->pagetable,addr,(char *)&sStack_48,0x18);
    iVar1 = iVar1 >> 0x1f;
  }
  else {
    iVar1 = -1;
  }
  return iVar1;
}


// Function: fileread

int fileread(file *f,uint64 addr,int n)

{
  anon_enum_32 aVar1;
  int iVar2;
  
                    /* Unresolved local var: int r@[???] */
  if (f->readable == '\0') {
    iVar2 = -1;
  }
  else {
    aVar1 = f->type;
    if (aVar1 == FD_PIPE) {
      iVar2 = piperead(f->pipe,addr,n);
    }
    else if (aVar1 == FD_DEVICE) {
      if ((ushort)f->major < 10) {
        if (devsw[f->major].read == (_func_int_int_uint64_int *)0x0) {
          iVar2 = -1;
        }
        else {
          iVar2 = (*devsw[f->major].read)(1,addr,n);
        }
      }
      else {
        iVar2 = -1;
      }
    }
    else {
      if (aVar1 != FD_INODE) {
                    /* WARNING: Subroutine does not return */
        panic("fileread");
      }
      ilock(f->ip);
      iVar2 = readi(f->ip,1,addr,f->off,n);
      if (iVar2 != 0) {
        f->off = f->off + iVar2;
      }
      iunlock(f->ip);
    }
  }
  return iVar2;
}


// Function: filewrite

int filewrite(file *f,uint64 addr,int n)

{
  anon_enum_32 aVar1;
  uint n_00;
  uint uVar2;
  ulong uVar3;
  ulong uVar4;
  
  uVar3 = (ulong)(uint)n;
                    /* Unresolved local var: int r@[???]
                       Unresolved local var: int ret@[???] */
  if (f->writable == '\0') {
    return -1;
  }
  aVar1 = f->type;
  if (aVar1 == FD_PIPE) {
    n = pipewrite(f->pipe,addr,n);
  }
  else if (aVar1 == FD_DEVICE) {
    if ((ushort)f->major < 10) {
      if (devsw[f->major].write == (_func_int_int_uint64_int *)0x0) {
        n = -1;
      }
      else {
        n = (*devsw[f->major].write)(1,addr,n);
      }
    }
    else {
      n = -1;
    }
  }
  else {
    if (aVar1 != FD_INODE) {
                    /* WARNING: Subroutine does not return */
      panic("filewrite");
    }
                    /* Unresolved local var: int max@[???]
                       Unresolved local var: int i@[???] */
    if (uVar3 == 0) {
      uVar4 = 0;
    }
    else {
      uVar4 = 0;
                    /* Unresolved local var: int n1@[???] */
      do {
        n_00 = n - (int)uVar4;
        if (0xc00 < (int)n_00) {
          n_00 = 0xc00;
        }
        begin_op();
        ilock(f->ip);
        uVar2 = writei(f->ip,1,uVar4 + addr,f->off,n_00);
        if ((ulong)uVar2 != 0) {
          f->off = f->off + uVar2;
        }
        iunlock(f->ip);
        end_op();
      } while (((long)(int)n_00 == (ulong)uVar2) &&
              (uVar4 = (ulong)(int)(uVar2 + (int)uVar4), (long)uVar4 < (long)uVar3));
    }
    if (uVar3 != uVar4) {
      n = -1;
    }
  }
  return n;
}


// Function: pipealloc

int pipealloc(file **f0,file **f1)

{
  file *pfVar1;
  pipe *lk;
  
                    /* Unresolved local var: pipe * pi@[???] */
  *f1 = (file *)0x0;
  *f0 = (file *)0x0;
  pfVar1 = filealloc();
  *f0 = pfVar1;
  if (pfVar1 != (file *)0x0) {
    pfVar1 = filealloc();
    *f1 = pfVar1;
    if (pfVar1 == (file *)0x0) {
      pfVar1 = *f0;
      if (pfVar1 == (file *)0x0) {
        return -1;
      }
    }
    else {
      lk = kalloc();
      if (lk != (pipe *)0x0) {
        lk->readopen = 1;
        lk->writeopen = 1;
        lk->nwrite = 0;
        lk->nread = 0;
        initlock(&lk->lock,"pipe");
        (*f0)->type = FD_PIPE;
        (*f0)->readable = '\x01';
        (*f0)->writable = '\0';
        (*f0)->pipe = lk;
        (*f1)->type = FD_PIPE;
        (*f1)->readable = '\0';
        (*f1)->writable = '\x01';
        (*f1)->pipe = lk;
        return 0;
      }
      pfVar1 = *f0;
      if (pfVar1 == (file *)0x0) goto LAB_ram_8000438e;
    }
    fileclose(pfVar1);
  }
LAB_ram_8000438e:
  if (*f1 != (file *)0x0) {
    fileclose(*f1);
  }
  return -1;
}


// Function: pipeclose

void pipeclose(pipe *pi,int writable)

{
  long lVar1;
  
  acquire(&pi->lock);
  if (writable == 0) {
    pi->readopen = 0;
    wakeup(&pi->nwrite);
  }
  else {
    pi->writeopen = 0;
    wakeup(&pi->nread);
  }
  lVar1._0_4_ = pi->readopen;
  lVar1._4_4_ = pi->writeopen;
  if (lVar1 == 0) {
    release(&pi->lock);
    kfree(pi);
  }
  else {
    release(&pi->lock);
  }
  return;
}


// Function: pipewrite

int pipewrite(pipe *pi,uint64 addr,int n)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  proc *p;
  long lVar4;
  char local_51;
  
                    /* Unresolved local var: int i@[???]
                       Unresolved local var: proc * pr@[???] */
  p = myproc();
  acquire(&pi->lock);
  if ((ulong)(uint)n == 0) {
    lVar4 = 0;
  }
  else {
    lVar4 = 0;
                    /* Unresolved local var: char ch@[???] */
    do {
      if ((pi->readopen == 0) || (iVar2 = killed(p), iVar2 != 0)) {
        release(&pi->lock);
        return -1;
      }
      if (pi->nwrite == pi->nread + 0x200) {
        wakeup(&pi->nread);
        sleep(&pi->nwrite,&pi->lock);
      }
      else {
        uVar3 = copyin(p->pagetable,&local_51,lVar4 + addr,1);
        if ((ulong)uVar3 == 0xffffffffffffffff) break;
        uVar1 = pi->nwrite;
        pi->nwrite = uVar1 + 1;
        pi->data[(long)(int)uVar1 & 0x1ff] = local_51;
        lVar4 = (long)((int)lVar4 + 1);
      }
    } while (lVar4 < (long)(ulong)(uint)n);
  }
  wakeup(&pi->nread);
  release(&pi->lock);
  return (int)lVar4;
}


// Function: piperead

int piperead(pipe *pi,uint64 addr,int n)

{
  int iVar1;
  uint uVar2;
  proc *p;
  ulong uVar3;
  ulong uVar4;
  ulong uVar5;
  char local_41;
  
                    /* Unresolved local var: int i@[???]
                       Unresolved local var: proc * pr@[???]
                       Unresolved local var: char ch@[???] */
  uVar3 = (ulong)(uint)n;
  p = myproc();
  acquire(&pi->lock);
  if (pi->nread == pi->nwrite) {
    do {
      if (pi->writeopen == 0) break;
      iVar1 = killed(p);
      if (iVar1 != 0) {
        release(&pi->lock);
        return -1;
      }
      sleep(&pi->nread,&pi->lock);
    } while (pi->nread == pi->nwrite);
  }
  uVar4 = 0;
  uVar5 = uVar4;
  if (uVar3 != 0) {
    while (uVar5 = uVar4, (long)(int)pi->nwrite != (long)(int)pi->nread) {
      local_41 = pi->data[(long)(int)pi->nread & 0x1ff];
      uVar2 = copyout(p->pagetable,addr,&local_41,1);
      if ((ulong)uVar2 == 0xffffffffffffffff) {
        if (uVar4 == 0) {
          uVar5 = 0xffffffffffffffff;
        }
        break;
      }
      pi->nread = pi->nread + 1;
      uVar4 = (ulong)((int)uVar4 + 1);
      addr = addr + 1;
      uVar5 = uVar3;
      if (uVar3 == uVar4) break;
    }
  }
  wakeup(&pi->nwrite);
  release(&pi->lock);
  return (int)uVar5;
}


// Function: flags2perm

int flags2perm(int flags)

{
  uint uVar1;
  
                    /* Unresolved local var: int perm@[???] */
  uVar1 = (flags & 1U) << 3;
  if ((flags & 2U) != 0) {
    uVar1 = uVar1 | 4;
  }
  return uVar1;
}


// Function: kexec

/* WARNING: Removing unreachable block (ram,0x80004950) */
/* WARNING: Removing unreachable block (ram,0x80004914) */

int kexec(char *path,char **argv)

{
  char cVar1;
  uint off;
  int iVar2;
  uint n;
  ulong uVar3;
  long lVar4;
  int iVar5;
  uint uVar6;
  int iVar7;
  proc *ppVar8;
  inode *ip;
  pagetable_t pagetable;
  uint64 uVar9;
  uint64 uVar10;
  char *pcVar11;
  pagetable_t pagetable_00;
  int iVar12;
  ulong uVar13;
  ulong uVar14;
  ulong *puVar15;
  char *local_208;
  char **local_200;
  uint64 local_1f8;
  int local_1e8;
  int local_1e4;
  int local_1e0;
  ulong local_1d8;
  int local_1c8;
  undefined4 uStack_1c4;
  ulong local_1c0;
  int local_1b0 [6];
  uint64 local_198;
  uint local_190;
  ushort local_178;
  ulong local_170 [32];
  ulong uStack_70;
  
                    /* Unresolved local var: char * s@[???]
                       Unresolved local var: char * last@[???]
                       Unresolved local var: int i@[???]
                       Unresolved local var: int off@[???]
                       Unresolved local var: uint64 argc@[???]
                       Unresolved local var: uint64 sz@[???]
                       Unresolved local var: uint64 sp@[???]
                       Unresolved local var: uint64[32] ustack@[???]
                       Unresolved local var: uint64 stackbase@[???]
                       Unresolved local var: elfhdr elf@[???]
                       Unresolved local var: inode * ip@[???]
                       Unresolved local var: proghdr ph@[???]
                       Unresolved local var: pagetable_t pagetable@[???]
                       Unresolved local var: pagetable_t oldpagetable@[???]
                       Unresolved local var: proc * p@[???]
                       Unresolved local var: uint64 oldsz@[???]
                       Unresolved local var: uint64 sz1@[???] */
  ppVar8 = myproc();
  begin_op();
  ip = namei(path);
  if (ip == (inode *)0x0) {
    end_op();
    return -1;
  }
  ilock(ip);
  iVar5 = readi(ip,0,(uint64)local_1b0,0,0x40);
  if (((iVar5 != 0x40) || (local_1b0[0] != 0x464c457f)) ||
     (pagetable = proc_pagetable(ppVar8), pagetable == (pagetable_t)0x0)) goto LAB_ram_80004644;
  if (local_178 == 0) {
    uVar10 = 0;
  }
  else {
    iVar5 = 0;
                    /* Unresolved local var: uint64 sz1@[???] */
                    /* Unresolved local var: uint i@[???]
                       Unresolved local var: uint n@[???]
                       Unresolved local var: uint64 pa@[???] */
    local_1f8 = 0;
    off = local_190;
    do {
      iVar7 = readi(ip,0,(uint64)&local_1e8,off,0x38);
      if (iVar7 != 0x38) goto LAB_ram_8000491a;
      uVar10 = local_1f8;
      if (local_1e8 == 1) {
        if (((local_1c0 < CONCAT44(uStack_1c4,local_1c8)) ||
            (uVar3 = local_1c0 + local_1d8, uVar3 < local_1d8)) || ((local_1d8 & 0xfff) != 0))
        goto LAB_ram_8000491a;
        iVar7 = flags2perm(local_1e4);
        uVar10 = uvmalloc(pagetable,local_1f8,uVar3,iVar7);
        iVar2 = local_1c8;
        uVar3 = local_1d8;
        iVar7 = local_1e0;
        if (uVar10 == 0) goto LAB_ram_8000491a;
        uVar14 = (ulong)local_1c8;
        if (uVar14 != 0) {
          uVar13 = 0;
          do {
            uVar9 = walkaddr(pagetable,(uVar13 & 0xffffffff) + uVar3);
            if (uVar9 == 0) {
                    /* WARNING: Subroutine does not return */
              panic("loadseg: address should exist");
            }
            iVar12 = (int)uVar13;
            n = iVar2 - iVar12;
            if (0x1000 < (uint)(iVar2 - iVar12)) {
              n = 0x1000;
            }
            uVar6 = readi(ip,0,uVar9,iVar7 + iVar12,n);
            local_1f8 = uVar10;
            if (n != uVar6) goto LAB_ram_8000491a;
            uVar13 = (ulong)(iVar12 + 0x1000);
          } while (uVar13 < uVar14);
        }
      }
      iVar5 = iVar5 + 1;
      off = off + 0x38;
      local_1f8 = uVar10;
    } while (iVar5 < (int)(uint)local_178);
  }
  iunlockput(ip);
  end_op();
  ppVar8 = myproc();
  uVar9 = ppVar8->sz;
  uVar3 = uVar10 + 0xfff & 0xfffffffffffff000;
  local_1f8 = uvmalloc(pagetable,uVar3,uVar3 + 0x2000,4);
  if (local_1f8 == 0) {
LAB_ram_800047b8:
    ip = (inode *)0x0;
    local_1f8 = uVar3;
  }
  else {
    uvmclear(pagetable,local_1f8 - 0x2000);
    pcVar11 = *argv;
    uVar3 = local_1f8;
    if (pcVar11 == (char *)0x0) {
      lVar4 = 0;
LAB_ram_8000483c:
      local_170[lVar4] = 0;
      uVar14 = uVar3 + (lVar4 + 1) * -8 & 0xfffffffffffffff0;
      uVar3 = local_1f8;
      if (local_1f8 - 0x1000 <= uVar14) {
        copyout(pagetable,uVar14,(char *)local_170,(lVar4 + 1) * 8);
        ppVar8->trapframe->a1 = uVar14;
        cVar1 = *path;
        local_208 = path;
        while (cVar1 != '\0') {
          path = path + 1;
          if (cVar1 == '/') {
            local_208 = path;
          }
          cVar1 = *path;
        }
        safestrcpy(ppVar8->name,local_208,0x10);
        pagetable_00 = ppVar8->pagetable;
        ppVar8->pagetable = pagetable;
        ppVar8->sz = local_1f8;
        ppVar8->trapframe->epc = local_198;
        ppVar8->trapframe->sp = uVar14;
        proc_freepagetable(pagetable_00,uVar9);
        return (int)lVar4;
      }
      goto LAB_ram_800047b8;
    }
    puVar15 = local_170;
    lVar4 = 0;
    local_200 = argv;
    do {
      iVar5 = strlen(pcVar11);
      uVar3 = uVar3 - (long)(iVar5 + 1) & 0xfffffffffffffff0;
      if (uVar3 < local_1f8 - 0x1000) {
        ip = (inode *)0x0;
        goto LAB_ram_8000491a;
      }
      pcVar11 = *local_200;
      iVar5 = strlen(pcVar11);
      copyout(pagetable,uVar3,pcVar11,(long)(iVar5 + 1));
      *puVar15 = uVar3;
      lVar4 = lVar4 + 1;
      pcVar11 = local_200[1];
      if (pcVar11 == (char *)0x0) goto LAB_ram_8000483c;
      puVar15 = puVar15 + 1;
      local_200 = local_200 + 1;
    } while (puVar15 != &uStack_70);
    ip = (inode *)0x0;
  }
LAB_ram_8000491a:
  proc_freepagetable(pagetable,local_1f8);
  if (ip == (inode *)0x0) {
    return -1;
  }
LAB_ram_80004644:
  iunlockput(ip);
  end_op();
  return -1;
}


// Function: argfd

int argfd(int n,int *pfd,file **pf)

{
  int iVar1;
  proc *ppVar2;
  file *pfVar3;
  uint local_24;
  
                    /* Unresolved local var: int fd@[???]
                       Unresolved local var: file * f@[???] */
  argint(n,(int *)&local_24);
  if (local_24 < 0x10) {
    ppVar2 = myproc();
    pfVar3 = ppVar2->ofile[(int)local_24];
    if (pfVar3 == (file *)0x0) {
      iVar1 = -1;
    }
    else {
      if (pfd != (int *)0x0) {
        *pfd = local_24;
      }
      iVar1 = 0;
      if (pf != (file **)0x0) {
        *pf = pfVar3;
      }
    }
  }
  else {
    iVar1 = -1;
  }
  return iVar1;
}


// Function: fdalloc

int fdalloc(file *f)

{
  proc *ppVar1;
  long lVar2;
  file **ppfVar3;
  
                    /* Unresolved local var: int fd@[???]
                       Unresolved local var: proc * p@[???] */
  ppVar1 = myproc();
  ppfVar3 = ppVar1->ofile;
  lVar2 = 0;
  do {
    if (*ppfVar3 == (file *)0x0) {
      ppVar1->ofile[lVar2] = f;
      goto LAB_ram_800049d6;
    }
    lVar2 = (long)((int)lVar2 + 1);
    ppfVar3 = ppfVar3 + 1;
  } while (lVar2 != 0x10);
  lVar2 = -1;
LAB_ram_800049d6:
  return (int)lVar2;
}


// Function: create

/* WARNING: Removing unreachable block (ram,0x80004b08) */

inode * create(char *path,short type,short major,short minor)

{
  inode *ip;
  inode *ip_00;
  char acStack_50 [16];
  
                    /* Unresolved local var: inode * ip@[???]
                       Unresolved local var: inode * dp@[???]
                       Unresolved local var: char[14] name@[???] */
  ip = nameiparent(path,acStack_50);
  if (ip == (inode *)0x0) {
    ip_00 = (inode *)0x0;
  }
  else {
    ilock(ip);
    ip_00 = dirlookup(ip,acStack_50,(uint *)0x0);
    if (ip_00 == (inode *)0x0) {
      ip_00 = ialloc(ip->dev,type);
      if (ip_00 == (inode *)0x0) {
        iunlockput(ip);
      }
      else {
        ilock(ip_00);
        ip_00->major = major;
        ip_00->minor = minor;
        ip_00->nlink = 1;
        iupdate(ip_00);
        if (type == 1) {
          dirlink(ip_00,".",ip_00->inum);
          dirlink(ip_00,"..",ip->inum);
          dirlink(ip,acStack_50,ip_00->inum);
          ip->nlink = ip->nlink + 1;
          iupdate(ip);
        }
        else {
          dirlink(ip,acStack_50,ip_00->inum);
        }
        iunlockput(ip);
      }
    }
    else {
      iunlockput(ip);
      ilock(ip_00);
      if ((type != 2) || (1 < (ushort)(ip_00->type - 2U))) {
        iunlockput(ip_00);
        ip_00 = (inode *)0x0;
      }
    }
  }
  return ip_00;
}


// Function: sys_dup

/* WARNING: Removing unreachable block (ram,0x80004b6c) */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint64 sys_dup(void)

{
  uint uVar1;
  file *local_28;
  
                    /* Unresolved local var: file * f@[???]
                       Unresolved local var: int fd@[???] */
  argfd(0,(int *)0x0,&local_28);
  uVar1 = fdalloc(local_28);
  filedup(local_28);
  return (ulong)uVar1;
}


// Function: sys_read

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint64 sys_read(void)

{
  uint uVar1;
  uint64 local_28;
  int local_1c;
  file *local_18;
  
                    /* Unresolved local var: file * f@[???]
                       Unresolved local var: int n@[???]
                       Unresolved local var: uint64 p@[???] */
  argaddr(1,&local_28);
  argint(2,&local_1c);
  argfd(0,(int *)0x0,&local_18);
  uVar1 = fileread(local_18,local_28,local_1c);
  return (ulong)uVar1;
}


// Function: sys_write

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint64 sys_write(void)

{
  uint uVar1;
  uint64 local_28;
  int local_1c;
  file *local_18;
  
                    /* Unresolved local var: file * f@[???]
                       Unresolved local var: int n@[???]
                       Unresolved local var: uint64 p@[???] */
  argaddr(1,&local_28);
  argint(2,&local_1c);
  argfd(0,(int *)0x0,&local_18);
  uVar1 = filewrite(local_18,local_28,local_1c);
  return (ulong)uVar1;
}


// Function: sys_close

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint64 sys_close(void)

{
  proc *ppVar1;
  file *local_20;
  int local_14;
  
                    /* Unresolved local var: int fd@[???]
                       Unresolved local var: file * f@[???] */
  argfd(0,&local_14,&local_20);
  ppVar1 = myproc();
  ppVar1->ofile[local_14] = (file *)0x0;
  fileclose(local_20);
  return 0;
}


// Function: sys_fstat

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint64 sys_fstat(void)

{
  uint uVar1;
  uint64 local_20;
  file *local_18;
  
                    /* Unresolved local var: file * f@[???]
                       Unresolved local var: uint64 st@[???] */
  argaddr(1,&local_20);
  argfd(0,(int *)0x0,&local_18);
  uVar1 = filestat(local_18,local_20);
  return (ulong)uVar1;
}


// Function: sys_link

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint64 sys_link(void)

{
  inode *ip;
  inode *ip_00;
  char acStack_130 [128];
  char acStack_b0 [128];
  char acStack_30 [16];
  
                    /* Unresolved local var: char[14] name@[???]
                       Unresolved local var: char[128] new@[???]
                       Unresolved local var: char[128] old@[???]
                       Unresolved local var: inode * dp@[???]
                       Unresolved local var: inode * ip@[???] */
  argstr(0,acStack_130,0x80);
  argstr(1,acStack_b0,0x80);
  begin_op();
  ip = namei(acStack_130);
  if (ip == (inode *)0x0) {
    end_op();
  }
  else {
    ilock(ip);
    if (ip->type == 1) {
      iunlockput(ip);
      end_op();
    }
    else {
      ip->nlink = ip->nlink + 1;
      iupdate(ip);
      iunlock(ip);
      ip_00 = nameiparent(acStack_b0,acStack_30);
      if (ip_00 != (inode *)0x0) {
        ilock(ip_00);
        if (ip_00->dev == ip->dev) {
          dirlink(ip_00,acStack_30,ip->inum);
          iunlockput(ip_00);
          iput(ip);
          end_op();
          return 0;
        }
        iunlockput(ip_00);
      }
      ilock(ip);
      ip->nlink = ip->nlink + -1;
      iupdate(ip);
      iunlockput(ip);
      end_op();
    }
  }
  return 0xffffffffffffffff;
}


// Function: sys_unlink

/* WARNING: Removing unreachable block (ram,0x80004ef2) */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint64 sys_unlink(void)

{
  int iVar1;
  inode *ip;
  inode *ip_00;
  uint64 uVar2;
  uint off;
  short local_e8 [10];
  uint local_d4;
  char acStack_d0 [128];
  char acStack_50 [16];
  undefined1 auStack_40 [24];
  
                    /* Unresolved local var: inode * ip@[???]
                       Unresolved local var: inode * dp@[???]
                       Unresolved local var: dirent de@[???]
                       Unresolved local var: char[14] name@[???]
                       Unresolved local var: char[128] path@[???]
                       Unresolved local var: uint off@[???] */
  argstr(0,acStack_d0,0x80);
  begin_op();
  ip = nameiparent(acStack_d0,acStack_50);
  if (ip == (inode *)0x0) {
    end_op();
    uVar2 = 0xffffffffffffffff;
  }
  else {
    ilock(ip);
    iVar1 = namecmp(acStack_50,".");
    if (((iVar1 == 0) || (iVar1 = namecmp(acStack_50,".."), iVar1 == 0)) ||
       (ip_00 = dirlookup(ip,acStack_50,&local_d4), ip_00 == (inode *)0x0)) {
LAB_ram_80004edc:
      iunlockput(ip);
      end_op();
      uVar2 = 0xffffffffffffffff;
    }
    else {
      ilock(ip_00);
      if (ip_00->nlink < 1) {
                    /* WARNING: Subroutine does not return */
        panic("unlink: nlink < 1");
      }
                    /* Unresolved local var: int off@[???]
                       Unresolved local var: dirent de@[???] */
      if ((ip_00->type == 1) && (0x20 < ip_00->size)) {
        off = 0x20;
        do {
          iVar1 = readi(ip_00,0,(uint64)local_e8,off,0x10);
          if (iVar1 != 0x10) {
                    /* WARNING: Subroutine does not return */
            panic("isdirempty: readi");
          }
          if (local_e8[0] != 0) {
            iunlockput(ip_00);
            goto LAB_ram_80004edc;
          }
          off = off + 0x10;
        } while (off < ip_00->size);
      }
      memset(auStack_40,0,0x10);
      iVar1 = writei(ip,0,(uint64)auStack_40,local_d4,0x10);
      if (iVar1 != 0x10) {
                    /* WARNING: Subroutine does not return */
        panic("unlink: writei");
      }
      if (ip_00->type == 1) {
        ip->nlink = ip->nlink + -1;
        iupdate(ip);
      }
      iunlockput(ip);
      ip_00->nlink = ip_00->nlink + -1;
      iupdate(ip_00);
      iunlockput(ip_00);
      end_op();
      uVar2 = 0;
    }
  }
  return uVar2;
}


// Function: sys_open

/* WARNING: Removing unreachable block (ram,0x80005026) */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint64 sys_open(void)

{
  uint uVar1;
  inode *ip;
  file *f;
  uint64 uVar2;
  uint local_b4;
  char acStack_b0 [136];
  
                    /* Unresolved local var: char[128] path@[???]
                       Unresolved local var: int fd@[???]
                       Unresolved local var: int omode@[???]
                       Unresolved local var: file * f@[???]
                       Unresolved local var: inode * ip@[???]
                       Unresolved local var: int n@[???] */
  argint(1,(int *)&local_b4);
  argstr(0,acStack_b0,0x80);
  begin_op();
  if ((local_b4 & 0x200) == 0) {
    ip = namei(acStack_b0);
    if (ip == (inode *)0x0) {
      end_op();
      return 0xffffffffffffffff;
    }
    ilock(ip);
    if (ip->type == 1) {
      if (local_b4 != 0) {
        iunlockput(ip);
        end_op();
        return 0xffffffffffffffff;
      }
      goto LAB_ram_80004f60;
    }
  }
  else {
    ip = create(acStack_b0,2,0,0);
    if (ip == (inode *)0x0) {
      end_op();
      return 0xffffffffffffffff;
    }
  }
  if ((ip->type == 3) && (9 < (ushort)ip->major)) {
    iunlockput(ip);
    end_op();
    return 0xffffffffffffffff;
  }
LAB_ram_80004f60:
  f = filealloc();
  if (f == (file *)0x0) {
    iunlockput(ip);
    end_op();
    uVar2 = 0xffffffffffffffff;
  }
  else {
    uVar1 = fdalloc(f);
    uVar2 = (uint64)uVar1;
    if (ip->type == 3) {
      f->type = FD_DEVICE;
      f->major = ip->major;
    }
    else {
      f->type = FD_INODE;
      f->off = 0;
    }
    f->ip = ip;
    f->readable = ((byte)local_b4 ^ 1) & 1;
    f->writable = (local_b4 & 3) != 0;
    if (((local_b4 & 0x400) != 0) && (ip->type == 2)) {
      itrunc(ip);
    }
    iunlock(ip);
    end_op();
  }
  return uVar2;
}


// Function: sys_mkdir

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint64 sys_mkdir(void)

{
  inode *ip;
  uint64 uVar1;
  char acStack_90 [128];
  
                    /* Unresolved local var: char[128] path@[???]
                       Unresolved local var: inode * ip@[???] */
  begin_op();
  argstr(0,acStack_90,0x80);
  ip = create(acStack_90,1,0,0);
  if (ip == (inode *)0x0) {
    end_op();
    uVar1 = 0xffffffffffffffff;
  }
  else {
    iunlockput(ip);
    end_op();
    uVar1 = 0;
  }
  return uVar1;
}


// Function: sys_mknod

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint64 sys_mknod(void)

{
  inode *ip;
  uint64 uVar1;
  short local_98 [2];
  short local_94 [2];
  char acStack_90 [128];
  
                    /* Unresolved local var: inode * ip@[???]
                       Unresolved local var: char[128] path@[???]
                       Unresolved local var: int major@[???]
                       Unresolved local var: int minor@[???] */
  begin_op();
  argint(1,(int *)local_94);
  argint(2,(int *)local_98);
  argstr(0,acStack_90,0x80);
  ip = create(acStack_90,3,local_94[0],local_98[0]);
  if (ip == (inode *)0x0) {
    end_op();
    uVar1 = 0xffffffffffffffff;
  }
  else {
    iunlockput(ip);
    end_op();
    uVar1 = 0;
  }
  return uVar1;
}


// Function: sys_chdir

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint64 sys_chdir(void)

{
  proc *ppVar1;
  inode *ip;
  uint64 uVar2;
  char acStack_a0 [128];
  
                    /* Unresolved local var: char[128] path@[???]
                       Unresolved local var: inode * ip@[???]
                       Unresolved local var: proc * p@[???] */
  ppVar1 = myproc();
  begin_op();
  argstr(0,acStack_a0,0x80);
  ip = namei(acStack_a0);
  if (ip == (inode *)0x0) {
    end_op();
    uVar2 = 0xffffffffffffffff;
  }
  else {
    ilock(ip);
    if (ip->type == 1) {
      iunlock(ip);
      iput(ppVar1->cwd);
      end_op();
      ppVar1->cwd = ip;
      uVar2 = 0;
    }
    else {
      iunlockput(ip);
      end_op();
      uVar2 = 0xffffffffffffffff;
    }
  }
  return uVar2;
}


// Function: sys_exec

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint64 sys_exec(void)

{
  char **ppcVar1;
  uint uVar2;
  char *buf;
  long lVar3;
  char **ppcVar4;
  uint64 local_1c0;
  uint64 local_1b8;
  char *local_1b0 [32];
  char *apcStack_b0 [16];
  
                    /* Unresolved local var: char[128] path@[???]
                       Unresolved local var: char *[32] argv@[???]
                       Unresolved local var: int i@[???]
                       Unresolved local var: uint64 uargv@[???]
                       Unresolved local var: uint64 uarg@[???]
                       Unresolved local var: int ret@[???] */
  argaddr(1,&local_1b8);
  argstr(0,(char *)apcStack_b0,0x80);
  memset(local_1b0,0,0x100);
  ppcVar1 = local_1b0;
  lVar3 = 0;
  ppcVar4 = ppcVar1;
  do {
    fetchaddr(lVar3 * 8 + local_1b8,&local_1c0);
    if (local_1c0 == 0) {
      local_1b0[(int)lVar3] = (char *)0x0;
      uVar2 = kexec((char *)apcStack_b0,local_1b0);
      do {
        if (*ppcVar1 == (char *)0x0) {
          return (ulong)uVar2;
        }
        kfree(*ppcVar1);
        ppcVar1 = ppcVar1 + 1;
      } while (ppcVar1 != apcStack_b0);
      return (ulong)uVar2;
    }
    buf = kalloc();
    *ppcVar4 = buf;
    if (buf == (char *)0x0) break;
    fetchstr(local_1c0,buf,0x1000);
    lVar3 = lVar3 + 1;
    ppcVar4 = ppcVar4 + 1;
  } while (lVar3 != 0x20);
  do {
    if (*ppcVar1 == (char *)0x0) {
      return 0xffffffffffffffff;
    }
    kfree(*ppcVar1);
    ppcVar1 = ppcVar1 + 1;
  } while (ppcVar1 != apcStack_b0);
  return 0xffffffffffffffff;
}


// Function: sys_pipe

/* WARNING: Removing unreachable block (ram,0x8000531e) */
/* WARNING: Removing unreachable block (ram,0x80005326) */
/* WARNING: Removing unreachable block (ram,0x80005330) */
/* WARNING: Removing unreachable block (ram,0x800052ee) */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint64 sys_pipe(void)

{
  proc *ppVar1;
  int local_40;
  int local_3c;
  file *local_38;
  file *local_30;
  uint64 local_28 [2];
  
                    /* Unresolved local var: uint64 fdarray@[???]
                       Unresolved local var: file * rf@[???]
                       Unresolved local var: file * wf@[???]
                       Unresolved local var: int fd0@[???]
                       Unresolved local var: int fd1@[???]
                       Unresolved local var: proc * p@[???] */
  ppVar1 = myproc();
  argaddr(0,local_28);
  pipealloc(&local_30,&local_38);
  local_3c = -1;
  local_3c = fdalloc(local_30);
  local_40 = fdalloc(local_38);
  copyout(ppVar1->pagetable,local_28[0],(char *)&local_3c,4);
  copyout(ppVar1->pagetable,local_28[0] + 4,(char *)&local_40,4);
  return 0;
}


// Function: $xrv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0_zmmul1p0

undefined1  [16]
_xrv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0_zmmul1p0
          (undefined8 param_1,undefined8 param_2)

{
  undefined1 auVar1 [16];
  
  kerneltrap();
  auVar1._8_8_ = param_2;
  auVar1._0_8_ = param_1;
  return auVar1;
}


// Function: plicinit

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void plicinit(void)

{
  _DAT_ram_0c000028 = 1;
  _DAT_ram_0c000004 = 1;
  return;
}


// Function: plicinithart

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void plicinithart(void)

{
  int iVar1;
  
                    /* Unresolved local var: int hart@[???] */
  iVar1 = cpuid();
  *(undefined4 *)((long)(iVar1 << 8) + 0xc002080) = 0x402;
  *(undefined4 *)((long)(iVar1 << 0xd) + 0xc201000) = 0;
  return;
}


// Function: plic_claim

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

int plic_claim(void)

{
  int iVar1;
  
                    /* Unresolved local var: int hart@[???]
                       Unresolved local var: int irq@[???] */
  iVar1 = cpuid();
  return *(int *)((long)(iVar1 << 0xd) + 0xc201004);
}


// Function: plic_complete

void plic_complete(int irq)

{
  int iVar1;
  
                    /* Unresolved local var: int hart@[???] */
  iVar1 = cpuid();
  *(int *)((long)(iVar1 << 0xd) + 0xc201004) = irq;
  return;
}


// Function: free_desc

void free_desc(int i)

{
  virtq_desc *pvVar1;
  ulong uVar2;
  
  uVar2 = (ulong)(uint)i;
  if (7 < uVar2) {
                    /* WARNING: Subroutine does not return */
    panic("free_desc 1");
  }
  if (disk.free[uVar2] == '\0') {
    disk.desc[uVar2].addr = 0;
    pvVar1 = disk.desc;
    disk.desc[uVar2].len = 0;
    pvVar1[uVar2].flags = 0;
    pvVar1[uVar2].next = 0;
    disk.free[uVar2] = '\x01';
    wakeup(disk.free);
    return;
  }
                    /* WARNING: Subroutine does not return */
  panic("free_desc 2");
}


// Function: virtio_disk_init

/* WARNING: Removing unreachable block (ram,0x80005674) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void virtio_disk_init(void)

{
                    /* Unresolved local var: uint32 status@[???]
                       Unresolved local var: uint64 features@[???]
                       Unresolved local var: uint32 max@[???] */
  initlock(&disk.vdisk_lock,"virtio_disk");
  if ((((_DAT_ram_10001000 != 0x74726976) || (_DAT_ram_10001004 != 2)) || (_DAT_ram_10001008 != 2))
     || (_DAT_ram_1000100c != 0x554d4551)) {
                    /* WARNING: Subroutine does not return */
    panic("could not find virtio disk");
  }
  _DAT_ram_10001020 = _DAT_ram_10001010 & 0xc7ffe75f;
  _DAT_ram_10001070 = 0xb;
  _DAT_ram_10001030 = 0;
  if (_DAT_ram_10001044 != 0) {
                    /* WARNING: Subroutine does not return */
    panic("virtio disk should not be ready");
  }
  if (_DAT_ram_10001034 != 0) {
    if (_DAT_ram_10001034 < 8) {
                    /* WARNING: Subroutine does not return */
      panic("virtio disk max queue too short");
    }
    disk.desc = kalloc();
    disk.avail = kalloc();
    disk.used = kalloc();
    if (((disk.desc != (virtq_desc *)0x0) && (disk.avail != (virtq_avail *)0x0)) &&
       (disk.used != (virtq_used *)0x0)) {
      memset(disk.desc,0,0x1000);
      memset(disk.avail,0,0x1000);
      memset(disk.used,0,0x1000);
      _DAT_ram_10001038 = 8;
      _DAT_ram_10001080 = disk.desc._0_4_;
      _DAT_ram_10001084 = disk.desc._4_4_;
      _DAT_ram_10001090 = (int)disk.avail;
      _DAT_ram_10001094 = (int)((ulong)disk.avail >> 0x20);
      _DAT_ram_100010a0 = (int)disk.used;
      _DAT_ram_100010a4 = (int)((ulong)disk.used >> 0x20);
      _DAT_ram_10001044 = 1;
                    /* Unresolved local var: int i@[???] */
      builtin_strncpy(disk.free,"\x01\x01\x01\x01\x01\x01\x01\x01",8);
      _DAT_ram_10001070 = 0xf;
      return;
    }
                    /* WARNING: Subroutine does not return */
    panic("virtio disk kalloc");
  }
                    /* WARNING: Subroutine does not return */
  panic("virtio disk has no queue 0");
}


// Function: virtio_disk_rw

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void virtio_disk_rw(buf *b,int write)

{
  ushort uVar1;
  ushort uVar2;
  uint uVar3;
  virtq_desc *pvVar4;
  long lVar5;
  int *piVar6;
  disk *pdVar7;
  long lVar8;
  long lVar9;
  int iVar10;
  ulong uVar11;
  int local_70 [6];
  
                    /* Unresolved local var: uint64 sector@[???]
                       Unresolved local var: int[3] idx@[???]
                       Unresolved local var: virtio_blk_req * buf0@[???] */
  uVar3 = b->blockno;
  acquire(&disk.vdisk_lock);
                    /* Unresolved local var: int i@[???] */
                    /* Unresolved local var: int i@[???] */
  do {
    piVar6 = local_70;
    iVar10 = 0;
    while( true ) {
      pdVar7 = &disk;
      lVar9 = 0;
      while (pdVar7->free[0] == '\0') {
        lVar9 = (long)((int)lVar9 + 1);
        pdVar7 = (disk *)((long)&pdVar7->desc + 1);
        if (lVar9 == 8) {
          *piVar6 = -1;
          goto LAB_ram_80005734;
        }
      }
      disk.free[lVar9] = '\0';
      *piVar6 = (int)lVar9;
      if (lVar9 < 0) break;
      iVar10 = iVar10 + 1;
      piVar6 = piVar6 + 1;
      if (iVar10 == 3) {
        lVar9 = (long)local_70[0];
        disk.ops[lVar9].type = (uint)(write != 0);
        disk.ops[lVar9].reserved = 0;
        disk.ops[lVar9].sector = (ulong)(uVar3 << 1);
        disk.desc[lVar9].addr = lVar9 * 0x10 + 0x80020ad0;
        pvVar4 = disk.desc;
        disk.desc[lVar9].len = 0x10;
        pvVar4[lVar9].flags = 1;
        lVar8 = (long)local_70[1];
        pvVar4[lVar9].next = (uint16)local_70[1];
        pvVar4[lVar8].addr = (uint64)b->data;
        pvVar4 = disk.desc;
        disk.desc[lVar8].len = 0x400;
        pvVar4[lVar8].flags = (ushort)(write == 0) << 1 | 1;
        lVar5 = (long)local_70[2];
        pvVar4[lVar8].next = (uint16)local_70[2];
        disk.info[lVar9].status = -1;
        pvVar4[lVar5].addr = lVar9 * 0x10 + 0x80020a58;
        pvVar4 = disk.desc;
        disk.desc[lVar5].len = 1;
        pvVar4[lVar5].flags = 2;
        pvVar4[lVar5].next = 0;
        b->disk = 1;
        disk.info[lVar9].b = b;
        (disk.avail)->ring[(ulong)(disk.avail)->idx & 7] = (uint16)local_70[0];
        fence();
        (disk.avail)->idx = (disk.avail)->idx + 1;
        fence();
        _DAT_ram_10001050 = 0;
        iVar10 = b->disk;
        while (iVar10 == 1) {
          sleep(b,&disk.vdisk_lock);
          iVar10 = b->disk;
        }
        disk.info[local_70[0]].b = (buf *)0x0;
                    /* Unresolved local var: int flag@[???]
                       Unresolved local var: int nxt@[???] */
        uVar11 = (long)local_70[0];
        do {
          uVar1 = disk.desc[uVar11].flags;
          uVar2 = disk.desc[uVar11].next;
          free_desc((int)uVar11);
          uVar11 = (ulong)uVar2;
        } while ((uVar1 & 1) != 0);
        release(&disk.vdisk_lock);
        return;
      }
    }
LAB_ram_80005734:
                    /* Unresolved local var: int j@[???] */
    if ((0 < iVar10) && (free_desc(local_70[0]), 1 < iVar10)) {
      free_desc(local_70[1]);
    }
    sleep(disk.free,&disk.vdisk_lock);
  } while( true );
}


// Function: virtio_disk_intr

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void virtio_disk_intr(void)

{
  uint32 uVar1;
  buf *chan;
  
  acquire(&disk.vdisk_lock);
  _DAT_ram_10001064 = _DAT_ram_10001060 & 3;
  fence();
  if (disk.used_idx != (disk.used)->idx) {
    do {
                    /* Unresolved local var: int id@[???]
                       Unresolved local var: buf * b@[???] */
      fence();
      uVar1 = (disk.used)->ring[(ulong)disk.used_idx & 7].id;
      if (disk.info[(int)uVar1].status != '\0') {
                    /* WARNING: Subroutine does not return */
        panic("virtio_disk_intr status");
      }
      chan = disk.info[(int)uVar1].b;
      chan->disk = 0;
      wakeup(chan);
      disk.used_idx = disk.used_idx + 1;
    } while ((disk.used)->idx != disk.used_idx);
  }
  release(&disk.vdisk_lock);
  return;
}


// Function: trampoline

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined1  [16]
trampoline(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
          undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  undefined1 auVar1 [16];
  undefined8 in_ra;
  undefined8 in_t0;
  undefined8 in_t1;
  undefined8 in_t2;
  undefined8 unaff_s0;
  undefined8 unaff_s1;
  undefined8 unaff_s2;
  undefined8 unaff_s3;
  undefined8 unaff_s4;
  undefined8 unaff_s5;
  undefined8 unaff_s6;
  undefined8 unaff_s7;
  undefined8 unaff_s8;
  undefined8 unaff_s9;
  undefined8 unaff_s10;
  undefined8 unaff_s11;
  undefined8 in_t3;
  undefined8 in_t4;
  undefined8 in_t5;
  undefined8 in_t6;
  
  _DAT_ram_3fffffe038 = gp;
  _DAT_ram_3fffffe040 = tp;
  sfence.vma(0,0);
  satp = _DAT_ram_3fffffe000;
  sfence.vma(0,0);
  _DAT_ram_3fffffe028 = in_ra;
  _DAT_ram_3fffffe030 = (undefined1 *)register0x00002010;
  _DAT_ram_3fffffe048 = in_t0;
  _DAT_ram_3fffffe050 = in_t1;
  _DAT_ram_3fffffe058 = in_t2;
  _DAT_ram_3fffffe060 = unaff_s0;
  _DAT_ram_3fffffe068 = unaff_s1;
  _DAT_ram_3fffffe070 = param_1;
  _DAT_ram_3fffffe078 = param_2;
  _DAT_ram_3fffffe080 = param_3;
  _DAT_ram_3fffffe088 = param_4;
  _DAT_ram_3fffffe090 = param_5;
  _DAT_ram_3fffffe098 = param_6;
  _DAT_ram_3fffffe0a0 = param_7;
  _DAT_ram_3fffffe0a8 = param_8;
  _DAT_ram_3fffffe0b0 = unaff_s2;
  _DAT_ram_3fffffe0b8 = unaff_s3;
  _DAT_ram_3fffffe0c0 = unaff_s4;
  _DAT_ram_3fffffe0c8 = unaff_s5;
  _DAT_ram_3fffffe0d0 = unaff_s6;
  _DAT_ram_3fffffe0d8 = unaff_s7;
  _DAT_ram_3fffffe0e0 = unaff_s8;
  _DAT_ram_3fffffe0e8 = unaff_s9;
  _DAT_ram_3fffffe0f0 = unaff_s10;
  _DAT_ram_3fffffe0f8 = unaff_s11;
  _DAT_ram_3fffffe100 = in_t3;
  _DAT_ram_3fffffe108 = in_t4;
  _DAT_ram_3fffffe110 = in_t5;
  _DAT_ram_3fffffe118 = in_t6;
  sscratch = param_1;
  satp = (*_DAT_ram_3fffffe010)();
  sfence.vma(0,0);
  sfence.vma(0,0);
  gp = _DAT_ram_3fffffe038;
  tp = _DAT_ram_3fffffe040;
  auVar1._8_8_ = _DAT_ram_3fffffe078;
  auVar1._0_8_ = _DAT_ram_3fffffe070;
  return auVar1;
}


// Function: userret

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined1  [16] userret(undefined8 param_1)

{
  sfence.vma(0,0);
  satp = param_1;
  sfence.vma(0,0);
  gp = _DAT_ram_3fffffe038;
  tp = _DAT_ram_3fffffe040;
  return _DAT_ram_3fffffe070;
}

