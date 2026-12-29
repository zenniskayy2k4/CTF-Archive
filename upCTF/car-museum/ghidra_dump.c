
// Function: _init

int _init(EVP_PKEY_CTX *ctx)

{
  int iVar1;
  
  iVar1 = 0;
  if (PTR___gmon_start___00403ff8 != (undefined *)0x0) {
    iVar1 = (*(code *)PTR___gmon_start___00403ff8)();
  }
  return iVar1;
}


// Function: FUN_00401020

void FUN_00401020(void)

{
  (*(code *)PTR_00404010)();
  return;
}


// Function: _start

void processEntry _start(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00403ff0)(main,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: _dl_relocate_static_pie

void _dl_relocate_static_pie(void)

{
  return;
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x0040117d) */
/* WARNING: Removing unreachable block (ram,0x00401187) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x004011bf) */
/* WARNING: Removing unreachable block (ram,0x004011c9) */

void register_tm_clones(void)

{
  return;
}


// Function: __do_global_dtors_aux

void __do_global_dtors_aux(void)

{
  if (completed_0 == '\0') {
    deregister_tm_clones();
    completed_0 = 1;
    return;
  }
  return;
}


// Function: welcome

void welcome(void)

{
  puts(
      "                                   .__                              \n  _____   ____  ______  _  __ ____ |  |   ____  ____   _____   ____  \n /     \\_/ __ \\/  _ \\ \\/ \\/ // __ \\|  | _/ ___\\/  _ \\ /     \\_/ __ \\ \n|  Y Y  \\  ___(  <_> )     /\\  ___/|  |_\\  \\__(  <_> )  Y Y  \\  ___/ \n|__|_|  /\\___  >____/ \\/\\_/  \\___  >____/\\___  >____/|__|_|  /\\___  >\n      \\/     \\/                  \\/          \\/            \\/     \\/ \n"
      );
  return;
}


// Function: populate_cats

void populate_cats(undefined4 *param_1)

{
  *param_1 = 0x756e6163;
  *(undefined2 *)(param_1 + 1) = 0x6163;
  *(undefined1 *)((long)param_1 + 6) = 0;
  *(undefined8 *)(param_1 + 4) = 0x61787469666f66;
  *(undefined8 *)(param_1 + 0x14) = 0x6f63737572726166;
  *(undefined1 *)(param_1 + 0x16) = 0;
  *(undefined8 *)(param_1 + 0x18) = 0x61672061646e6167;
  *(undefined8 *)(param_1 + 0x1a) = 0x7365206d6d206f74;
  param_1[0x1c] = 0x65726163;
  *(undefined2 *)(param_1 + 0x1d) = 0x6563;
  *(undefined1 *)((long)param_1 + 0x76) = 0;
  *(undefined8 *)(param_1 + 0x28) = 0x7261696761747365;
  *(undefined2 *)(param_1 + 0x2a) = 0x6f69;
  *(undefined1 *)((long)param_1 + 0xaa) = 0;
  *(undefined8 *)(param_1 + 0x2c) = 0x6420756f62616361;
  *(undefined8 *)(param_1 + 0x2e) = 0x726172746e652065;
  *(undefined1 *)(param_1 + 0x30) = 0;
  return;
}


// Function: print_menu

void print_menu(void)

{
  puts("\n\n============ MENU ============");
  puts("| 1. Look at a cat           |");
  puts("| 2. Add a new cat           |");
  puts("| 3. Edit a cat description  |");
  puts("| 4. Exit the museum         |");
  puts("==============================");
  return;
}


// Function: print_cat

void print_cat(int param_1)

{
  if (param_1 == 3) {
    puts(
        "\t _._     _,-\'\"\"`-._\n\t(,-.`._,\'(       |\\`-/|\n\t    `-.-\' \\ )-`( , o o)\n\t          `-    \\`_`\"\'-\n"
        );
    return;
  }
  if (param_1 < 4) {
    if (param_1 == 2) {
      puts("\t \\    /\\\n\t  )  ( \')\n\t (  /  )\n\t  \\(__)|\n");
      return;
    }
    if (param_1 < 3) {
      if (param_1 == 0) {
        puts("\t |\\__/,|   (`\\\n\t |_ _  |.--.) )\n\t ( T   )     /\n\t(((^_(((/(((_/\n");
        return;
      }
      if (param_1 == 1) {
        puts("\t  ^~^  ,\n\t (\'Y\') )\n\t /   \\/\n\t(\\|||/)\n");
        return;
      }
    }
  }
  puts("meow");
  return;
}


// Function: museum

void museum(void)

{
  int iVar1;
  long lVar2;
  char *pcVar3;
  char local_33d;
  int local_33c;
  char local_338 [16];
  char acStack_328 [788];
  char local_14 [8];
  int local_c;
  
  pcVar3 = local_338;
  for (lVar2 = 100; lVar2 != 0; lVar2 = lVar2 + -1) {
    pcVar3[0] = '\0';
    pcVar3[1] = '\0';
    pcVar3[2] = '\0';
    pcVar3[3] = '\0';
    pcVar3[4] = '\0';
    pcVar3[5] = '\0';
    pcVar3[6] = '\0';
    pcVar3[7] = '\0';
    pcVar3 = pcVar3 + 8;
  }
  local_c = 3;
  local_33c = -1;
  welcome();
  populate_cats(local_338);
  while( true ) {
    while( true ) {
      print_menu();
      printf("Choice: ");
      iVar1 = __isoc99_scanf(&DAT_00402387,&local_33c);
      if (iVar1 != 1) {
                    /* WARNING: Subroutine does not return */
        exit(0);
      }
      getchar();
      if (local_33c == 1) break;
      if (local_33c == 2) {
        local_33c = -1;
        if (local_c < 10) {
          printf("\nWhat\'s the new cat\'s name? ");
          fflush(stdin);
          fgets(local_338 + (long)local_c * 0x50,0x20,stdin);
          local_c = local_c + 1;
        }
        else {
          puts("No more cats!");
        }
      }
      else if (local_33c == 3) {
        local_33c = -1;
        printf("\nWhich cat\'s description are you editing? ");
        iVar1 = __isoc99_scanf(&DAT_00402387,&local_33c);
        if (iVar1 != 1) {
                    /* WARNING: Subroutine does not return */
          exit(0);
        }
        getchar();
        if ((local_33c < local_c) && (-1 < local_33c)) {
          printf("\nYou chose: %s!\n\n",local_338 + (long)local_33c * 0x50);
          print_cat(local_33c % 4);
          printf("New description: ");
          fflush(stdin);
          fgets(acStack_328 + (long)local_33c * 0x50,0x40,stdin);
          puts("Description updated!");
        }
        else {
          puts("There\'s no such cat!");
        }
      }
      else {
        if (local_33c == 4) {
          local_33c = -1;
          printf(
                "\n\nWe hope you liked the cat museum! Would you like to write a quick review? [y/n]: "
                );
          iVar1 = __isoc99_scanf(&DAT_004024fc,&local_33d);
          if (iVar1 == 1) {
            getchar();
            if (local_33d == DAT_004024ff) {
              puts("We appreciate you!");
              printf("Review: ");
              fflush(stdin);
              fgets(local_14,0x20,stdin);
            }
            return;
          }
                    /* WARNING: Subroutine does not return */
          exit(0);
        }
        local_33c = -1;
        puts("Invalid option");
      }
    }
    local_33c = -1;
    puts("\nI guess that\'s what you came here for, right?");
    printf("\nWhich cat do you want to see? ");
    iVar1 = __isoc99_scanf(&DAT_00402387,&local_33c);
    if (iVar1 != 1) break;
    getchar();
    if ((local_33c < local_c) && (-1 < local_33c)) {
      puts("\n");
      print_cat(local_33c % 4);
      printf("\nName: %s\n",local_338 + (long)local_33c * 0x50);
      printf("Description: %s\n",acStack_328 + (long)local_33c * 0x50);
    }
    else {
      puts("There\'s no such cat!");
    }
  }
                    /* WARNING: Subroutine does not return */
  exit(0);
}


// Function: main

undefined8 main(void)

{
  setvbuf(stdout,(char *)0x0,2,0);
  museum();
  return 0;
}


// Function: _fini

void _fini(void)

{
  return;
}

