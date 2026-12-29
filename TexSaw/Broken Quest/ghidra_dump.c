
// Function: _init

int _init(EVP_PKEY_CTX *ctx)

{
  int iVar1;
  
  iVar1 = 0;
  if (PTR___gmon_start___00104fe8 != (undefined *)0x0) {
    iVar1 = (*(code *)PTR___gmon_start___00104fe8)();
  }
  return iVar1;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00104f98)();
  return;
}


// Function: _start

void processEntry _start(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00104fd8)(main,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x00101163) */
/* WARNING: Removing unreachable block (ram,0x0010116f) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x001011a4) */
/* WARNING: Removing unreachable block (ram,0x001011b0) */

void register_tm_clones(void)

{
  return;
}


// Function: __do_global_dtors_aux

void __do_global_dtors_aux(void)

{
  if (completed_0 == '\0') {
    if (PTR___cxa_finalize_00104ff8 != (undefined *)0x0) {
      __cxa_finalize(__dso_handle);
    }
    deregister_tm_clones();
    completed_0 = 1;
    return;
  }
  return;
}


// Function: reset

void reset(void *param_1)

{
  memset(param_1,0,8);
  return;
}


// Function: rotate

void rotate(undefined4 *param_1)

{
  undefined4 uVar1;
  int local_10;
  
  uVar1 = param_1[7];
  for (local_10 = 6; -1 < local_10; local_10 = local_10 + -1) {
    param_1[(long)local_10 + 1] = param_1[local_10];
  }
  *param_1 = uVar1;
  return;
}


// Function: increment

void increment(int *param_1)

{
  *param_1 = *param_1 + 1;
  param_1[4] = param_1[4] + 1;
  return;
}


// Function: add_sub

void add_sub(int *param_1)

{
  *param_1 = *param_1 + 3;
  param_1[3] = param_1[3] + -2;
  return;
}


// Function: modulo

void modulo(int *param_1)

{
  *param_1 = *param_1 / 5;
  param_1[6] = param_1[6] % 5;
  return;
}


// Function: swap

void swap(undefined4 *param_1)

{
  undefined4 uVar1;
  
  uVar1 = *param_1;
  *param_1 = param_1[5];
  param_1[5] = uVar1;
  return;
}


// Function: bitshift

void bitshift(long param_1)

{
  *(int *)(param_1 + 4) = *(int *)(param_1 + 4) * 2;
  *(int *)(param_1 + 0x1c) = *(int *)(param_1 + 0x1c) >> 1;
  return;
}


// Function: flip_sign

void flip_sign(int *param_1)

{
  *param_1 = -*param_1;
  param_1[2] = -param_1[2];
  return;
}


// Function: char_clamp

int char_clamp(int param_1)

{
  return param_1 % 0x100;
}


// Function: op0

void op0(char param_1,int param_2)

{
  char_clamp(param_2 + param_1 + 0x30);
  return;
}


// Function: op1

undefined8 op1(char param_1,int param_2)

{
  undefined8 uVar1;
  
  if ((param_1 == '\0') || (param_2 == 0)) {
    if (param_2 == 0) {
      if (param_1 == '\0') {
        uVar1 = 0;
      }
      else {
        uVar1 = char_clamp(0);
      }
    }
    else {
      uVar1 = char_clamp(param_2 * param_2);
    }
  }
  else {
    uVar1 = char_clamp(param_1 * param_2);
  }
  return uVar1;
}


// Function: op2

void op2(char param_1)

{
  char_clamp(param_1 + 1);
  return;
}


// Function: op3

void op3(char param_1,int param_2)

{
  char_clamp(param_2 + param_1);
  return;
}


// Function: op4

ulong op4(byte param_1,int param_2)

{
  ulong uVar1;
  
  if (param_2 == 0) {
    uVar1 = (ulong)param_1;
  }
  else {
    uVar1 = char_clamp((long)(int)(char)param_1 % (long)param_2 & 0xffffffff);
  }
  return uVar1;
}


// Function: op5

void op5(char param_1,int param_2)

{
  char_clamp(param_1 - param_2);
  return;
}


// Function: op6

void op6(char param_1,int param_2)

{
  undefined4 local_10;
  
  local_10 = param_2;
  if (param_2 < 0) {
    local_10 = -param_2;
  }
  char_clamp((int)param_1 << ((byte)local_10 & 0x1f));
  return;
}


// Function: op7

void op7(char param_1,int param_2)

{
  char_clamp(param_1 - param_2);
  return;
}


// Function: calc_val

char calc_val(long param_1,long param_2,int param_3)

{
  int iVar1;
  char local_11;
  int local_10;
  
  local_11 = (char)*(undefined4 *)(param_2 + (long)param_3 * 4);
  for (local_10 = 0; local_10 < 7; local_10 = local_10 + 1) {
    iVar1 = (param_3 + local_10) % 8;
    switch(*(undefined4 *)(param_1 + (long)iVar1 * 4)) {
    case 0:
      local_11 = op0((int)local_11,*(undefined4 *)(param_2 + (long)((iVar1 + 1) % 8) * 4));
      break;
    case 1:
      local_11 = op1((int)local_11,*(undefined4 *)(param_2 + (long)((iVar1 + 1) % 8) * 4));
      break;
    case 2:
      local_11 = op2((int)local_11,*(undefined4 *)(param_2 + (long)((iVar1 + 1) % 8) * 4));
      break;
    case 3:
      local_11 = op3((int)local_11,*(undefined4 *)(param_2 + (long)((iVar1 + 1) % 8) * 4));
      break;
    case 4:
      local_11 = op4((int)local_11,*(undefined4 *)(param_2 + (long)((iVar1 + 1) % 8) * 4));
      break;
    case 5:
      local_11 = op5((int)local_11,*(undefined4 *)(param_2 + (long)((iVar1 + 1) % 8) * 4));
      break;
    case 6:
      local_11 = op6((int)local_11,*(undefined4 *)(param_2 + (long)((iVar1 + 1) % 8) * 4));
      break;
    case 7:
      local_11 = op7((int)local_11,*(undefined4 *)(param_2 + (long)((iVar1 + 1) % 8) * 4));
      break;
    default:
      puts("Something went wrong! This shouldn\'t happen.");
    }
  }
  return local_11;
}


// Function: transform

void transform(long param_1,long param_2,undefined8 param_3,long param_4,int param_5,int param_6,
              int param_7)

{
  byte bVar1;
  undefined4 local_c;
  
  for (local_c = 0; local_c < param_7; local_c = local_c + 1) {
    bVar1 = calc_val(param_2,param_3,*(undefined4 *)(param_2 + (long)(local_c % 8) * 4));
    *(byte *)((local_c + param_6) + param_1) = bVar1 ^ *(byte *)(param_4 + (local_c + param_5));
  }
  return;
}


// Function: handle_flag

void handle_flag(long param_1)

{
  long in_FS_OFFSET;
  int local_258;
  int local_254;
  int local_248 [72];
  undefined1 local_128 [32];
  undefined1 local_108 [32];
  undefined1 local_e8 [32];
  undefined1 local_c8 [32];
  undefined1 local_a8 [32];
  undefined1 local_88 [32];
  undefined1 local_68 [32];
  undefined8 local_48;
  undefined8 local_40;
  undefined8 local_38;
  undefined7 local_30;
  undefined1 uStack_29;
  undefined7 uStack_28;
  undefined8 local_21;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  local_248[0] = 5;
  local_248[1] = 3;
  local_248[2] = 0;
  local_248[3] = 7;
  local_248[4] = 1;
  local_248[5] = 6;
  local_248[6] = 4;
  local_248[7] = 2;
  local_248[8] = 3;
  local_248[9] = 6;
  local_248[10] = 2;
  local_248[0xb] = 0;
  local_248[0xc] = 1;
  local_248[0xd] = 4;
  local_248[0xe] = 5;
  local_248[0xf] = 7;
  local_248[0x10] = 4;
  local_248[0x11] = 5;
  local_248[0x12] = 1;
  local_248[0x13] = 3;
  local_248[0x14] = 6;
  local_248[0x15] = 0;
  local_248[0x16] = 2;
  local_248[0x17] = 7;
  local_248[0x18] = 3;
  local_248[0x19] = 2;
  local_248[0x1a] = 5;
  local_248[0x1b] = 1;
  local_248[0x1c] = 4;
  local_248[0x1d] = 0;
  local_248[0x1e] = 6;
  local_248[0x1f] = 7;
  local_248[0x20] = 7;
  local_248[0x21] = 4;
  local_248[0x22] = 6;
  local_248[0x23] = 1;
  local_248[0x24] = 0;
  local_248[0x25] = 3;
  local_248[0x26] = 2;
  local_248[0x27] = 5;
  local_248[0x28] = 4;
  local_248[0x29] = 3;
  local_248[0x2a] = 0;
  local_248[0x2b] = 5;
  local_248[0x2c] = 6;
  local_248[0x2d] = 7;
  local_248[0x2e] = 1;
  local_248[0x2f] = 2;
  local_248[0x30] = 6;
  local_248[0x31] = 0;
  local_248[0x32] = 3;
  local_248[0x33] = 2;
  local_248[0x34] = 1;
  local_248[0x35] = 7;
  local_248[0x36] = 4;
  local_248[0x37] = 5;
  local_248[0x38] = 5;
  local_248[0x39] = 4;
  local_248[0x3a] = 2;
  local_248[0x3b] = 7;
  local_248[0x3c] = 3;
  local_248[0x3d] = 0;
  local_248[0x3e] = 6;
  local_248[0x3f] = 1;
  for (local_258 = 0; local_258 < 8; local_258 = local_258 + 1) {
    for (local_254 = 0; local_254 < 8; local_254 = local_254 + 1) {
      local_248[(long)local_254 + (long)local_258 * 8 + 0x40] =
           *(int *)(param_1 + (long)local_248[(long)local_254 + (long)local_258 * 8] * 4);
    }
  }
  local_48 = 0;
  local_40 = 0;
  local_38 = 0;
  local_30 = 0;
  uStack_29 = 0;
  uStack_28 = 0;
  local_21 = 0;
  transform(&local_48,local_248,local_248 + 0x40,&DAT_00103058,0x25,0,9);
  transform(&local_48,local_248 + 8,local_128,&DAT_00103058,0x20,9,5);
  transform(&local_48,local_248 + 0x10,local_108,&DAT_00103058,0x1a,0xe,6);
  transform(&local_48,local_248 + 0x18,local_e8,&DAT_00103058,0x15,0x14,5);
  transform(&local_48,local_248 + 0x20,local_c8,&DAT_00103058,0x10,0x19,5);
  transform(&local_48,local_248 + 0x28,local_a8,&DAT_00103058,0xd,0x1e,3);
  transform(&local_48,local_248 + 0x30,local_88,&DAT_00103058,6,0x21,7);
  transform(&local_48,local_248 + 0x38,local_68,&DAT_00103058,0,0x28,6);
  printf("Here\'s your reward: %s\n",&local_48);
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: turn_in

bool turn_in(void *param_1,void *param_2)

{
  int iVar1;
  
  iVar1 = memcmp(param_1,param_2,8);
  if (iVar1 == 0) {
    puts("You turned in the quest!\n");
    handle_flag(param_1);
  }
  else {
    puts("Objectives not met - can\'t turn in quest yet!\n");
  }
  return iVar1 != 0;
}


// Function: print_menu

void print_menu(void)

{
  puts("Choose an action [0-8] to (probably) advance your quest:");
  puts("0: Turn in Quest");
  puts("1: Reset");
  puts("2: Rotate Pillars");
  puts("3: Increase Heat");
  puts("4: Move Gold Coins");
  puts("5: Swing Sword");
  puts("6: Swap Gems");
  puts("7: Shift Sand Piles");
  puts("8: Reverse Polarity\n");
  return;
}


// Function: main

undefined8 main(void)

{
  long in_FS_OFFSET;
  byte local_61;
  int local_60;
  int local_5c;
  undefined1 local_58 [16];
  undefined1 local_48 [16];
  undefined4 local_38;
  undefined4 local_34;
  undefined4 local_30;
  undefined4 local_2c;
  undefined4 local_28;
  undefined4 local_24;
  undefined4 local_20;
  undefined4 local_1c;
  char local_18 [8];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  local_58 = (undefined1  [16])0x0;
  local_48 = (undefined1  [16])0x0;
  local_38 = 2;
  local_34 = 6;
  local_30 = 0xfffffffc;
  local_2c = 6;
  local_28 = 0;
  local_24 = 4;
  local_20 = 0xfffffffd;
  local_1c = 1;
  local_60 = 1;
  puts(
      "Interact with objects to advance your quest. Set all quest objective flags and turn in the quest to get the real flag."
      );
  while (local_60 != 0) {
    printf("Current Values: [ ");
    for (local_5c = 0; local_5c < 8; local_5c = local_5c + 1) {
      printf("%d\t",(ulong)*(uint *)(local_58 + (long)local_5c * 4));
    }
    puts("]");
    print_menu();
    memset(local_18,0,8);
    fgets(local_18,8,stdin);
    __isoc99_sscanf(local_18,&DAT_00103250,&local_61);
    local_61 = local_61 - 0x30;
    if (local_61 < 9) {
      switch(local_61) {
      case 0:
        local_60 = turn_in(local_58,&local_38);
        break;
      case 1:
        reset(local_58);
        break;
      case 2:
        rotate(local_58);
        break;
      case 3:
        increment(local_58);
        break;
      case 4:
        add_sub(local_58);
        break;
      case 5:
        modulo(local_58);
        break;
      case 6:
        swap(local_58);
        break;
      case 7:
        bitshift(local_58);
        break;
      case 8:
        flip_sign(local_58);
        break;
      default:
        puts("That\'s not a valid action.\n");
      }
    }
    else {
      puts("That\'s not a valid action.\n");
    }
  }
  if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    return 0;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: _fini

void _fini(void)

{
  return;
}

