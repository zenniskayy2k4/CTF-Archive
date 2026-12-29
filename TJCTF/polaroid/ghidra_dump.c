
// Function: entry

undefined8 entry(int param_1,long param_2)

{
  size_t sVar1;
  FILE *pFVar2;
  char *pcVar3;
  long lVar4;
  
  if (param_1 == 2) {
    pcVar3 = *(char **)(param_2 + 8);
    sVar1 = _strlen(pcVar3);
    if (((((((sVar1 == 0x11) && (*pcVar3 == 'e')) && (pcVar3[1] == 'x')) &&
          ((pcVar3[2] == 'p' && (pcVar3[3] == 'o')))) &&
         ((pcVar3[4] == 's' && ((pcVar3[5] == 'e' && (pcVar3[6] == 'T')))))) && (pcVar3[7] == 'h'))
       && (((((pcVar3[8] == 'e' && (pcVar3[9] == 'N')) && (pcVar3[10] == 'e')) &&
            (((pcVar3[0xb] == 'g' && (pcVar3[0xc] == 'a')) &&
             ((pcVar3[0xd] == 't' && ((pcVar3[0xe] == 'i' && (pcVar3[0xf] == 'v')))))))) &&
           (pcVar3[0x10] == 'e')))) {
      pFVar2 = _fopen("flag.png","wb");
      if (pFVar2 != (FILE *)0x0) {
        lVar4 = 0;
        do {
          _fputc((int)pcVar3[(ulong)((int)lVar4 + ((uint)((int)lVar4 * 0xf0f1) >> 0x14) * -0x11) &
                             0xffff] ^ (uint)(byte)(&_encrypted)[lVar4],pFVar2);
          lVar4 = lVar4 + 1;
        } while (lVar4 != 0x18b4);
        _fclose(pFVar2);
        _puts("developed flag.png");
        return 0;
      }
      _perror("fopen");
    }
    else {
      _puts("nope");
    }
  }
  else {
    _fprintf(*(FILE **)PTR____stderrp_100004000,"usage: %s <password>\n");
  }
  return 1;
}

