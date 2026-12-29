
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00403fe0 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00403fe0)();
  }
  return;
}


// Function: FUN_00401020

void FUN_00401020(void)

{
  (*(code *)PTR_00403ff8)();
  return;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00403fd8)
            (FUN_0040131b,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00401110

void FUN_00401110(void)

{
  return;
}


// Function: FUN_00401120

/* WARNING: Removing unreachable block (ram,0x0040112d) */
/* WARNING: Removing unreachable block (ram,0x00401137) */

void FUN_00401120(void)

{
  return;
}


// Function: FUN_00401150

/* WARNING: Removing unreachable block (ram,0x0040116f) */
/* WARNING: Removing unreachable block (ram,0x00401179) */

void FUN_00401150(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_004040b8 == '\0') {
    FUN_00401120();
    DAT_004040b8 = 1;
    return;
  }
  return;
}


// Function: FUN_004011c6

void FUN_004011c6(uint *param_1,int *param_2)

{
  uint local_1c;
  uint local_18;
  int local_10;
  int local_c;
  
  local_18 = *param_1;
  local_1c = param_1[1];
  local_c = 0;
  for (local_10 = 0; local_10 < 0x20; local_10 = local_10 + 1) {
    local_c = local_c + -0x61c88647;
    local_18 = local_18 +
               (local_1c * 0x10 + *param_2 ^ local_c + local_1c ^ param_2[1] + (local_1c >> 5));
    local_1c = local_1c +
               (local_18 * 0x10 + param_2[2] ^ local_c + local_18 ^ param_2[3] + (local_18 >> 5));
  }
  *param_1 = local_18;
  param_1[1] = local_1c;
  return;
}


// Function: FUN_004012a9

void FUN_004012a9(long param_1,uint param_2,undefined8 param_3)

{
  undefined8 local_14;
  uint local_c;
  
  for (local_c = 0; local_c < param_2 >> 2; local_c = local_c + 1) {
    local_14 = *(undefined8 *)(param_1 + (int)(local_c << 3));
    FUN_004011c6(&local_14,param_3);
    *(undefined8 *)((int)(local_c << 3) + param_1) = local_14;
  }
  return;
}


// Function: FUN_0040131b

undefined8 FUN_0040131b(void)

{
  int iVar1;
  size_t sVar2;
  char local_138 [256];
  undefined8 local_38;
  undefined8 local_30;
  void *local_20;
  int local_14;
  int local_10;
  int local_c;
  
  local_38 = 0x636e655f796e6974;
  local_30 = 0x79656b5f74707972;
  puts("Try to open the chest!");
  printf("Maybe try saying the magic word: ");
  fgets(local_138,0x100,stdin);
  sVar2 = strcspn(local_138,"\n");
  local_138[sVar2] = '\0';
  printf("input: %s\n",local_138);
  sVar2 = strlen(local_138);
  local_10 = (int)sVar2;
  local_14 = local_10 % 8;
  local_20 = malloc((long)(local_14 + local_10));
  memcpy(local_20,local_138,(long)local_10);
  memset((void *)((long)local_10 + (long)local_20),0,(long)local_14);
  local_10 = local_10 + local_14;
  FUN_004012a9(local_20,local_10,&local_38);
  printf("result: 0x");
  for (local_c = 0; local_c < local_10; local_c = local_c + 1) {
    printf("%02X",(ulong)*(byte *)((long)local_20 + (long)local_c));
  }
  putchar(10);
  if ((local_10 == 0x22) && (iVar1 = memcmp(local_20,&DAT_00404080,0x22), iVar1 == 0)) {
    puts("Congrats! Here\'s your treasure: ");
    puts("*******************************************************************************");
    puts("          |                   |                  |                     |");
    puts(" _________|________________.=\"\"_;=.______________|_____________________|_______");
    puts("|                   |  ,-\"_,=\"\"     `\"=.|                  |");
    puts("|___________________|__\"=._o`\"-._        `\"=.______________|___________________");
    puts("          |                `\"=._o`\"=._      _`\"=._                     |");
    puts(" _________|_____________________:=._o \"=._.\"_.-=\"\'\"=.__________________|_______");
    puts("|                   |    __.--\" , ; `\"=._o.\" ,-\"\"\"-._ \".   |");
    puts("|___________________|_._\"  ,. .` ` `` ,  `\"-._\"-._   \". \'__|___________________");
    puts("          |           |o`\"=._` , \"` `; .\". ,  \"-._\"-._; ;              |");
    puts(" _________|___________| ;`-.o`\"=._; .\" ` \'`.\"` . \"-._ /________________|_______");
    puts("|                   | |o;    `\"-.o`\"=._``  \'` \" ,__.--o;   |");
    puts("|___________________|_| ;     (#) `-.o `\"=.`_.--\"_o.-; ;___|___________________");
    puts("____/______/______/___|o;._    \"      `\".o|o_.--\"    ;o;____/______/______/____");
    puts("/______/______/______/_\"=._o--._        ; | ;        ; ;/______/______/______/_");
    puts("____/______/______/______/__\"=._o--._   ;o|o;     _._;o;____/______/______/____");
    puts("/______/______/______/______/____\"=._o._; | ;_.--\"o.--\"_/______/______/______/_");
    puts("____/______/______/______/______/_____\"=.o|o_.--\"\"___/______/______/______/____");
    puts("/______/______/______/______/______/______/______/______/______/______/________");
    puts("*******************************************************************************");
    free(local_20);
    return 0;
  }
  puts("Hmmmm.... didn\'t open...");
  free(local_20);
  return 0;
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

