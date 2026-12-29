```
zenniskayy@ZennisKayy:~$ nc chall.blackpinker.com 20937

ooooo   ooooo   .oooooo.   ooo        ooooo ooooo     ooo  .oooooo..o
`888'   `888'  d8P'  `Y8b  `88.       .888' `888'     `8' d8P'    `Y8
 888     888  888           888b     d'888   888       8  Y88bo.
 888ooooo888  888           8 Y88. .P  888   888       8   `"Y8888o.
 888     888  888           8  `888'   888   888       8       `"Y88b 8888888
 888     888  `88b    ooo   8    Y     888   `88.    .8'  oo     .d8P
o888o   o888o  `Y8bood8P'  o8o        o888o    `YbodP'    8""88888P'
                                                                                                            
  .oooooo.   ooooooooooooo oooooooooooo
 d8P'  `Y8b  8'   888   `8 `888'     `8
888               888       888
888               888       888oooo8
888               888       888    "
`88b    ooo       888       888
 `Y8bood8P'      o888o     o888o

  Answer each question correctly to proceed to the next.
  Answer ALL questions correctly to receive the flag.

  Commands:
    /start   - Begin the investigation
    /help    - Show this banner
    /quit    - Exit

  Type /start to begin!

/start


The attacker injected a malicious payload into the repository.
What is the filename of the main payload script in the scripts/ directory?
(Provide just the filename, e.g. 'index.js')

> setup.js

  Correct!

--- Question 2/12 ---
The attacker modified package.json to execute the payload automatically.
Which npm lifecycle hook did the attacker add to trigger on 'npm install'?
(Provide the hook name only, e.g. 'pretest')

postinstall

  Correct!

--- Question 3/12 ---
A small wrapper script before loading the main payload.
What is the full path of this wrapper, relative to the repo root?
(Provide the path, e.g. 'src/index.tsx')

scripts/trigger.js

  Correct!

--- Question 4/12 ---
How many trigger point that run the malicious code?
(Provide the number of trigger points, e.g. '1')

5

  Correct!

--- Question 5/12 ---
What pull request does the attacker inject malicious code?
(Provide full PR URL, e.g. 'https://github.com/user/repo/pull/123')

https://github.com/akusA-iahS/dangkyhocphan-HCMUS/pull/3

  Correct!

--- Question 6/12 ---
The exfiltrated data is encrypted before being sent. What is the encryption scheme?
(Provide the answer in format 'ALGORITHM-MODE', e.g. 'AES-128-CBC')

AES-256-GCM

  Correct!

--- Question 7/12 ---
C2 Domain?

hcmus.online

  Correct!

--- Question 8/12 ---
C2 endpoint path?

checkOnline

  Correct!

--- Question 9/12 ---
What compression algorithm is used to compress the plaintext before encryption?
(Provide the algorithm name, e.g. 'rar')

gzip

  Correct!

--- Question 10/12 ---
What is the AWS key?

sk_th1sisnotanrealaccesstokenhahah

  Correct!

--- Question 11/12 ---
Vitim's hostname?

DESKTOP-FKCVNBN

  Correct!

--- Question 12/12 ---
What was the time that the victim was first compromised?

2026-06-13T19:43:14.588Z

  Correct!

Hope you having fun with the challenge! Here's the final flag:
HCMUS-CTF{th1s_1z_th3_oRiginal_stuff_that_compr0miz3d_OpenAI_and_GitHub_but_m4d3_ez_n_fri3ndly_4_U_guyz}
```