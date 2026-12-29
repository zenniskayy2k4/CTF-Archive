
set pagination off
b *0x405800
commands
  silent
  set $top = *(unsigned long long*)($rdi + 0x10)
  set $type = *(unsigned char*)($top - 8)
  if ($type == 3)
    set $val = *(unsigned long long*)($top - 0x10)
    printf "VAL: %016llx\n", $val
  end
  continue
end
run
