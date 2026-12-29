zenniskayy@ZennisKayy:~$ nc chall.blackpinker.com 20894

ooooo   ooooo   .oooooo.   ooo        ooooo ooooo     ooo  .oooooo..o
`888'   `888'  d8P'  `Y8b  `88.       .888' `888'     `8' d8P'    `Y8
 888     888  888           888b     d'888   888       8  Y88bo.
 888ooooo888  888           8 Y88. .P 888   888       8   `"Y8888o.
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

  Repacked-app Android RAT forensics challenge.

  Answer each question correctly to proceed to the next.
  Answer ALL questions correctly to receive the flag.

  Commands:
    /start   - Begin the investigation
    /help    - Show this banner
    /quit    - Exit

  Type /start to begin!

/start

--- Question 1/8 ---
What is the package name of the payload injected into an app?
(e.g. 'com.example.evil')

> org.telegram.messenger.sync

  Correct!

--- Question 2/8 ---
What is the State Or Province (ST) field of the APK's signing certificate?
(e.g. 'California')

Yen Lang

  Correct!

--- Question 3/8 ---
Compared to the original clean APK, the repacked one declares exactly ONE extra permission. Which one?
(e.g. 'ACCESS_FINE_LOCATION')

READ_SMS

  Correct!

--- Question 4/8 ---
Before publishing its FCM token, the malware encrypts it with an RSA public. What is the filename of that
public-key?
(e.g. 'public.key')

update_verify.pem

  Correct!

--- Question 5/8 ---
The malware assigns each compromised device a unique id. What is the victim's UUID?
(e.g. 'abcd1234-ef5')

6943f036-9da

  Correct!

--- Question 6/8 ---
The malware talks to a Firebase Realtime Database. What is the Firebase
project-id it uses?
(e.g. 'my-project-12345')

telegram-3deb3

  Correct!

--- Question 7/8 ---
What is the fallback URL?
(e.g. 'https://1.2.3.4:5000')

https://firebase-cloud.net:5000

  Correct!

--- Question 8/8 ---
That's not the only node that is readable. Can you find the "secret" word?

h_c_m_u_s_2.0.2.6

  Incorrect. Try again.


That's not the only node that is readable. Can you find the "secret" word?

ilovekhoga

  Correct!

Hope you're having fun with the challenge! Here's the final flag:
HCMUS-CTF{d1d_y0u_know_f1reb4se_could_b3_used_as_c2_1nfrastructur3_0n_Android}
