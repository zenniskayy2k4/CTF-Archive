
// Function: entry

long processEntry entry(void)

{
  int iVar1;
  long lVar2;
  long lVar3;
  undefined4 uVar4;
  undefined4 extraout_EDX;
  undefined4 uVar5;
  undefined8 uVar6;
  undefined8 local_20;
  undefined8 local_10;
  
  local_10 = 0x1000;
  lVar2 = FUN_08008120(0,0x1000,3,0x22,0xffffffff);
  local_20 = 0;
  while( true ) {
    lVar3 = FUN_080087ff(0,lVar2 + local_20,local_10 - local_20);
    if (lVar3 < 0) {
      FUN_080087f4();
    }
    if (lVar3 == 0) break;
    local_20 = lVar3 + local_20;
    if (local_20 == local_10) {
      FUN_08008120(lVar2 + local_10,0x1000,3,0x100022,0xffffffff,0);
      local_10 = local_10 + 0x1000;
    }
  }
  iVar1 = FUN_08008820(lVar2,local_10,1);
  if (iVar1 != 0) {
    FUN_080087f4(1);
  }
  uVar6 = 0;
  uVar4 = 0x122;
  uVar5 = 0xffffffff;
  lVar3 = FUN_08008120(0,0x1000,3);
  lVar3 = lVar3 + 0x1000;
  FUN_080087de();
  lVar2 = FUN_08008813(lVar2,lVar3,extraout_EDX,uVar4,uVar5,uVar6);
  if (lVar2 == 0) {
    FUN_080087f4(1);
  }
  return lVar2;
}


// Function: FUN_08008120

long FUN_08008120(undefined8 param_1,undefined8 param_2,undefined4 param_3,undefined4 param_4,
                 undefined4 param_5,undefined8 param_6)

{
  long lVar1;
  
  lVar1 = FUN_08008813(param_1,param_2,param_3,param_4,param_5,param_6);
  if (lVar1 == 0) {
    FUN_080087f4(1);
  }
  return lVar1;
}


// Function: FUN_08008180

void FUN_08008180(undefined8 param_1)

{
  undefined8 uVar1;
  ulong uVar2;
  undefined8 *puVar3;
  ulong uStack_48;
  ulong uStack_30;
  
  FUN_080081c0(param_1);
  FUN_08008520(1,"\n",1);
  uStack_30 = 0;
  FUN_080087f4();
  if ((uStack_30 & 3) == 0) {
    uStack_30 = uStack_30 >> 2;
    if (0x1fffffffffffffff < uStack_30) {
      uStack_30 = uStack_30 + 0xc000000000000000;
    }
    FUN_080085c0(uStack_30);
  }
  else if (uStack_30 == 0x9f) {
    FUN_08008520(1,&DAT_0800886a,2);
  }
  else if (uStack_30 == 0x1f) {
    FUN_08008520(1,&DAT_0800886d,2);
  }
  else if ((uStack_30 & 0xff) == 0xf) {
    FUN_08008520(1,&DAT_08008870,2);
    FUN_08008710((int)(char)(uStack_30 >> 8));
  }
  else if (uStack_30 == 0x2f) {
    FUN_08008520(1,&DAT_08008873,2);
  }
  else if ((uStack_30 & 7) == 1) {
    FUN_08008520(1,&DAT_08008879,1);
    FUN_08008740(uStack_30);
    FUN_08008520(1,&DAT_08008874,1);
  }
  else if ((uStack_30 & 7) == 3) {
    uVar1 = *(undefined8 *)(uStack_30 - 3);
    FUN_08008520(1,&DAT_08008876,1);
    FUN_08008520(1,uStack_30 + 5,uVar1);
    FUN_08008520(1,&DAT_08008876,1);
  }
  else if ((uStack_30 & 7) == 2) {
    uVar2 = *(ulong *)(uStack_30 - 2);
    FUN_08008520(1,&DAT_08008878,2);
    for (uStack_48 = 0; uStack_48 < uVar2; uStack_48 = uStack_48 + 1) {
      FUN_080081c0(*(undefined8 *)(uStack_30 + 6 + uStack_48 * 8));
      if (uStack_48 != uVar2 - 1) {
        FUN_08008520(1,&DAT_080088d2,1);
      }
    }
    FUN_08008520(1,&DAT_08008874,1);
  }
  else if ((uStack_30 & 7) == 6) {
    puVar3 = (undefined8 *)(uStack_30 & 0xfffffffffffffff8);
    FUN_08008520(1,"#<lambda free_vars=",0x13);
    FUN_080081c0(puVar3[1] | 2);
    FUN_08008520(1," arity=",7);
    FUN_080085c0(puVar3[2]);
    FUN_08008520(1," offset=",8);
    FUN_080085c0(*puVar3);
    FUN_08008520(1,&DAT_080088a0,1);
  }
  else if (uStack_30 != 0xffffffffffffffff) {
    FUN_08008520(1,"value ",6);
    FUN_080085c0(uStack_30);
    FUN_08008520(1," is malformed.\n",0xf);
    FUN_080087f4(1);
  }
  return;
}


// Function: FUN_080081c0

void FUN_080081c0(ulong param_1)

{
  undefined8 uVar1;
  ulong uVar2;
  undefined8 *puVar3;
  ulong local_30;
  ulong local_18;
  
  if ((param_1 & 3) == 0) {
    local_18 = param_1 >> 2;
    if (0x1fffffffffffffff < local_18) {
      local_18 = local_18 + 0xc000000000000000;
    }
    FUN_080085c0(local_18);
  }
  else if (param_1 == 0x9f) {
    FUN_08008520(1,&DAT_0800886a,2);
  }
  else if (param_1 == 0x1f) {
    FUN_08008520(1,&DAT_0800886d,2);
  }
  else if ((param_1 & 0xff) == 0xf) {
    FUN_08008520(1,&DAT_08008870,2);
    FUN_08008710((int)(char)(param_1 >> 8));
  }
  else if (param_1 == 0x2f) {
    FUN_08008520(1,&DAT_08008873,2);
  }
  else if ((param_1 & 7) == 1) {
    FUN_08008520(1,&DAT_08008879,1);
    FUN_08008740(param_1);
    FUN_08008520(1,&DAT_08008874,1);
  }
  else if ((param_1 & 7) == 3) {
    uVar1 = *(undefined8 *)(param_1 - 3);
    FUN_08008520(1,&DAT_08008876,1);
    FUN_08008520(1,param_1 + 5,uVar1);
    FUN_08008520(1,&DAT_08008876,1);
  }
  else if ((param_1 & 7) == 2) {
    uVar2 = *(ulong *)(param_1 - 2);
    FUN_08008520(1,&DAT_08008878,2);
    for (local_30 = 0; local_30 < uVar2; local_30 = local_30 + 1) {
      FUN_080081c0(*(undefined8 *)(param_1 + 6 + local_30 * 8));
      if (local_30 != uVar2 - 1) {
        FUN_08008520(1,&DAT_080088d2,1);
      }
    }
    FUN_08008520(1,&DAT_08008874,1);
  }
  else if ((param_1 & 7) == 6) {
    puVar3 = (undefined8 *)(param_1 & 0xfffffffffffffff8);
    FUN_08008520(1,"#<lambda free_vars=",0x13);
    FUN_080081c0(puVar3[1] | 2);
    FUN_08008520(1," arity=",7);
    FUN_080085c0(puVar3[2]);
    FUN_08008520(1," offset=",8);
    FUN_080085c0(*puVar3);
    FUN_08008520(1,&DAT_080088a0,1);
  }
  else if (param_1 != 0xffffffffffffffff) {
    FUN_08008520(1,"value ",6);
    FUN_080085c0(param_1);
    FUN_08008520(1," is malformed.\n",0xf);
    FUN_080087f4(1);
  }
  return;
}


// Function: FUN_08008520

void FUN_08008520(undefined4 param_1,undefined8 param_2,long param_3)

{
  long lVar1;
  
  lVar1 = FUN_08008809(param_1,param_2,param_3);
  if ((lVar1 < 0) || ((lVar1 == 0 && (param_3 != 0)))) {
    FUN_080087f4(1);
  }
  return;
}


// Function: FUN_08008570

void FUN_08008570(void)

{
  undefined *local_28;
  undefined *local_20;
  undefined8 local_18;
  
  local_28 = PTR_s_cat_08008a60;
  local_20 = PTR_s_flag_txt_08008a68;
  local_18 = DAT_08008a70;
  FUN_0800882a("/bin/cat",&local_28,0);
  return;
}


// Function: FUN_080085c0

void FUN_080085c0(ulong param_1)

{
  ulong local_28;
  ulong local_18;
  ulong local_10;
  
  if (param_1 == 0x8000000000000000) {
    FUN_08008520(1,"-9223372036854775808",0x14);
  }
  else if (param_1 == 0) {
    FUN_08008520(1,&DAT_080088ce,1);
  }
  else {
    local_10 = param_1;
    if ((long)param_1 < 0) {
      DAT_08008a80 = 0x2d;
      local_10 = -param_1;
    }
    local_18 = (ulong)((long)param_1 < 0);
    for (local_28 = 10000000000000000000; local_10 < local_28; local_28 = local_28 / 10) {
    }
    for (local_28 = local_28 * 10; 1 < local_28; local_28 = local_28 / 10) {
      (&DAT_08008a80)[local_18] = (char)((local_10 % local_28) / (local_28 / 10)) + '0';
      local_18 = local_18 + 1;
    }
    FUN_08008520(1,&DAT_08008a80,local_18);
  }
  return;
}


// Function: FUN_08008710

void FUN_08008710(undefined1 param_1)

{
  undefined1 local_9;
  
  local_9 = param_1;
  FUN_08008520(1,&local_9,1);
  return;
}


// Function: FUN_08008740

void FUN_08008740(long param_1)

{
  ulong uVar1;
  
  uVar1 = *(ulong *)(param_1 + 7);
  FUN_080081c0(*(undefined8 *)(param_1 + -1));
  if (uVar1 != 0x2f) {
    if ((uVar1 & 7) == 1) {
      FUN_08008520(1,&DAT_080088d2,1);
      FUN_08008740(uVar1);
    }
    else {
      FUN_08008520(1,&DAT_080088d0,3);
      FUN_080081c0(uVar1);
    }
  }
  return;
}


// Function: FUN_080087de

void FUN_080087de(void)

{
  return;
}


// Function: FUN_080087f4

void FUN_080087f4(void)

{
  code *pcVar1;
  
  syscall();
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
}


// Function: FUN_080087ff

undefined8 FUN_080087ff(void)

{
  syscall();
  return 0;
}


// Function: FUN_08008809

undefined8 FUN_08008809(void)

{
  syscall();
  return 1;
}


// Function: FUN_08008813

undefined8 FUN_08008813(void)

{
  syscall();
  return 9;
}


// Function: FUN_08008820

undefined8 FUN_08008820(void)

{
  syscall();
  return 10;
}


// Function: FUN_0800882a

undefined8 FUN_0800882a(void)

{
  syscall();
  return 0x3b;
}

