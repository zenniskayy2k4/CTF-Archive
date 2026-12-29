```bash
zenniskayy@ZennisKayy:~$ nc ctf.axiosiiitl.dev 1337
==================================================
      SEQURI QUEST: THE SCHEDULER VAULT
==================================================
Welcome. You have access to the system task queue.
Submit your thread parameters to access the vault.
Max concurrent tasks: 4

> How many threads to spawn? (1-4): 4

> Select payload (1: X77, 2: Y88, 3: Z99, 4: W66): 1
> Priority (0 = Highest, 99 = Lowest): 50
> Burst Time Limit: 600

> Select payload (1: X77, 2: Y88, 3: Z99, 4: W66): 2
> Priority (0 = Highest, 99 = Lowest): 50
> Burst Time Limit: 601

> Select payload (1: X77, 2: Y88, 3: Z99, 4: W66): 3
> Priority (0 = Highest, 99 = Lowest): 50
> Burst Time Limit: 602

> Select payload (1: X77, 2: Y88, 3: Z99, 4: W66): 4
> Priority (0 = Highest, 99 = Lowest): 50
> Burst Time Limit: 603

[+] 0xHASH_MATCH: IIITL{pr10r1ty_b005t_4ct1v4t3d_52194357123987345}
```