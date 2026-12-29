```bash
E:\Cyber Security\CTF\EspilonCTF\Serial Experimental 00>py -3.12 solve.py
[x] Opening connection to espilon.net on port 33902
[x] Opening connection to espilon.net on port 33902: Trying 37.59.124.164
[+] Opening connection to espilon.net on port 33902: Done
[x] Opening connection to espilon.net on port 33903
[x] Opening connection to espilon.net on port 33903: Trying 37.59.124.164
[+] Opening connection to espilon.net on port 33903: Done
[+] Connected! Listening on TX, sending to RX...
Serial Experimental 00
TX online. Use RX channel to send commands.
> help
Commands:
  help
  whoami
  diag.uart
  diag.eeprom
  diag.order
  unlock <token>

> logs
unknown command
> whoami
node: serial-experimental-00
> diag.eeprom
[EEPROM] page 0x13
[EEPROM] frag_b_xor_hex=4056415a525f
[EEPROM] xor_key=0x13
> diag.uart
[UART] boot trace restored
[UART] frag_a_hex=4c41494e
[UART] frag_c_hex=3030
[UART] note: hex => ASCII
> diag.order
[ORDER] token format: <A>-<B>-<C>
[ORDER] A from diag.uart frag_a_hex
[ORDER] B from diag.eeprom frag_b_xor_hex (decode XOR)
[ORDER] C from diag.uart frag_c_hex
> unlock LAIN-SERIAL-00
[OK] maintenance unlocked
FLAG: ESPILON{l41n_s3r14l_3xp_00}
>
```