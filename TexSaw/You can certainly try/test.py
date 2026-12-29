class PRNG:
    def __init__(self, seed):
        self.mt = [0] * 624
        self.mt[0] = seed & 0xffffffff
        for i in range(1, 624):
            self.mt[i] = (1812433253 * (self.mt[i-1] ^ (self.mt[i-1] >> 30)) + i) & 0xffffffff
        self.index = 624

    def twist(self):
        for i in range(624):
            y = (self.mt[i] & 0x80000000) + (self.mt[(i+1)%624] & 0x7fffffff)
            canio = y >> 1
            if y % 2 != 0:
                canio ^= 0x9908b0df
            self.mt[i] = self.mt[(i+397)%624] ^ canio
        self.index = 0

    def extract(self):
        if self.index >= 624:
            self.twist()
        y = self.mt[self.index]
        y ^= y >> 11
        y ^= (y << 7) & 0x9D2C5680
        y ^= (y << 15) & 0xEFC60000
        y ^= y >> 18
        self.index += 1
        return y & 0xffffffff

# Khởi tạo PRNG
prng = PRNG(1131464071)
raw_rolls =[(prng.extract() % 20) + 1 for _ in range(2000)]
adv_rolls = raw_rolls[1000:2000] # Lấy chuỗi roll thứ 2
roll_idx = 0

def roll_d20():
    global roll_idx
    v = adv_rolls[roll_idx]
    roll_idx += 1
    return v

class Entity:
    def __init__(self, name, max_hp, ac, init_mod, dex_score, is_player, priority):
        self.name = name
        self.max_hp = max_hp
        self.hp = max_hp
        self.ac = ac
        self.init_mod = init_mod
        self.dex_score = dex_score
        self.is_player = is_player
        self.priority = priority
        self.exhaustion = 0
        self.death_successes = 0
        self.death_fails = 0
        self.can_react = True
        self.is_dodging = False
        self.skip_next = False
        self.shocked = False
        self.is_stunned = False
        self.stunned_enemies =[]
        self.ki = 5
        self.used_action_surge = False
        self.used_second_wind = False
        self.slots = {1: 4, 2: 3, 3: 2}

    def is_dead(self):
        if self.is_player: return self.death_fails >= 3
        return self.hp <= 0

    def take_damage(self, amount, is_crit=False):
        if amount <= 0: return
        was_zero = (self.hp == 0)
        self.hp = max(0, self.hp - amount)
        if self.hp == 0 and self.is_player:
            if was_zero: # Đã gục ngã từ trước
                self.death_fails += (2 if is_crit else 1)

rusty = Entity("Rusty", 70, 12, 2, 14, True, 1)
rusty.cha_mod = 0; rusty.per_mod = 1; rusty.dex_save = 2; rusty.acr_mod = 2
rusty.ath_mod = -1; rusty.inv_mod = 7; rusty.sur_mod = 1; rusty.con_save = 5; rusty.str_save = -1

foo = Entity("Foo", 155, 18, 2, 14, True, 2)
foo.cha_mod = -1; foo.per_mod = 4; foo.dex_save = 2; foo.acr_mod = 2
foo.ath_mod = 7; foo.inv_mod = 0; foo.sur_mod = 4; foo.con_save = 6; foo.str_save = 7

ukog = Entity("ukoG", 100, 16, 3, 16, True, 3)
ukog.cha_mod = 0; ukog.per_mod = 6; ukog.dex_save = 6; ukog.acr_mod = 6
ukog.ath_mod = 0; ukog.inv_mod = 1; ukog.sur_mod = 3; ukog.con_save = 2; ukog.str_save = 3

players = [rusty, foo, ukog]
melee_pairs = set()

def roll_check(entity, mod, is_ability_check=False):
    has_dis = (entity.exhaustion > 0 and is_ability_check)
    if has_dis: r = min(roll_d20(), roll_d20())
    else: r = roll_d20()
    return r + mod

def add_melee(p, npc):
    if not p.is_dead() and not npc.is_dead() and p.hp > 0 and npc.hp > 0:
        melee_pairs.add((p, npc))

def trigger_oa(mover):
    global melee_pairs
    if mover.is_player:
        hostiles = sorted([n for p, n in melee_pairs if p == mover], key=lambda x: x.priority)
        for h in hostiles:
            if not h.is_dead() and h.hp > 0 and h.can_react and not getattr(h, 'is_stunned', False):
                h.can_react = False
                if h.name.startswith("Goblin"): weapon_attack(h, mover, 4, 1, 1, is_melee=True)
                elif h.name == "Bulette": weapon_attack(h, mover, 7, 3, 4, is_melee=True)
    else:
        hostiles = sorted([p for p, n in melee_pairs if n == mover], key=lambda x: x.priority)
        for h in hostiles:
            if not h.is_dead() and h.hp > 0 and h.can_react and not getattr(h, 'is_stunned', False):
                h.can_react = False
                if h.name == "Rusty":
                    hit, _ = weapon_attack(h, mover, 7, 1, 5, dmg_type="lightning", is_melee=True)
                    if hit and not mover.is_dead(): mover.shocked = True
                elif h.name == "Foo":
                    weapon_attack(h, mover, 7, 2, 4, crit_range=19, is_melee=True)
                elif h.name == "ukoG":
                    weapon_attack(h, mover, 6, 1, 3, is_melee=True)

    melee_pairs = {(p, n) for p, n in melee_pairs if p != mover and n != mover}

def get_target(targets):
    while True:
        r1 = roll_d20()
        if r1 in[1, 20]: continue
        idx = -1
        if 2 <= r1 <= 7: idx = 1
        elif 8 <= r1 <= 13: idx = 2
        elif 14 <= r1 <= 19: idx = 3
        t = next((t for t in targets if getattr(t, 'priority', -1) == idx), None)
        if t and not t.is_dead():
            return t

def save_check(target, save_mod):
    if target.hp == 0 or getattr(target, 'is_stunned', False):
        return -999 # Auto-fail
    r = roll_d20()
    if target.is_dodging and save_mod == getattr(target, 'dex_save', None):
        r = max(r, roll_d20())
    return r + save_mod

def weapon_attack(attacker, target, hit_mod, dmg_dice, dmg_mod, is_adv=0, crit_range=20, dmg_type=None, is_melee=True):
    if target.is_dead():
        for _ in range(dmg_dice): roll_d20()
        return False, False

    if getattr(target, 'is_stunned', False) or target.hp == 0:
        is_adv = 1

    has_adv = (is_adv == 1)
    has_dis = (is_adv == -1) or target.is_dodging
    
    if has_adv and has_dis: r = roll_d20()
    elif has_adv: r = max(roll_d20(), roll_d20())
    elif has_dis: r = min(roll_d20(), roll_d20())
    else: r = roll_d20()

    is_crit = (r >= crit_range)
    if target.hp == 0 and is_melee and (r != 1 and r + hit_mod >= target.ac):
        is_crit = True

    is_hit = is_crit or (r != 1 and r + hit_mod >= target.ac)

    if is_hit:
        if attacker.name == "Foo" and dmg_dice == 2 and is_crit:
            dmg = 40 + dmg_mod
        else:
            dice_to_roll = dmg_dice * 2 if is_crit else dmg_dice
            dmg = sum(roll_d20() for _ in range(dice_to_roll)) + dmg_mod

        if target.name.startswith("Goblin") and dmg_type == "fire": dmg *= 2
        dmg = max(0, dmg)

        if target.name == "ukoG" and attacker.name.startswith("Goblin_Javelin"):
            if target.can_react:
                target.can_react = False
                dmg -= roll_d20()
                dmg = max(0, dmg)

        target.take_damage(dmg, is_crit)
        return True, is_crit
    return False, False

def rusty_turn(c, beh, target):
    if beh == 1: c.take_damage(2)
    elif beh in [2, 8, 9]: weapon_attack(c, target, 7, 1, 2, dmg_type="fire", is_melee=False)
    elif beh in [3, 18, 19]: trigger_oa(c)
    elif beh == 4:
        add_melee(c, target)
        hit, _ = weapon_attack(c, target, 7, 1, 5, dmg_type="lightning", is_melee=True)
        if hit and not target.is_dead(): target.shocked = True
    elif beh in [5, 10]: weapon_attack(c, target, 7, 1, 0, dmg_type="cold", is_melee=False)
    elif beh == 6:
        if c.slots[1] > 0:
            c.slots[1] -= 1
            for _ in range(3):
                if target.is_dead(): roll_d20()
                else: target.take_damage(roll_d20() + 2)
    elif beh in[7, 14]: pass
    elif beh in [11, 15, 16]:
        if c.slots[2] > 0:
            c.slots[2] -= 1
            for _ in range(3):
                if target.is_dead():
                    roll_d20(); roll_d20()
                else:
                    weapon_attack(c, target, 7, 2, 0, dmg_type="fire", is_melee=False)
    elif beh == 12:
        if c.slots[2] > 0:
            c.slots[2] -= 1
            for _ in range(4):
                if target.is_dead(): roll_d20()
                else: target.take_damage(roll_d20() + 2)
    elif beh in [13, 17]:
        if c.slots[3] > 0:
            c.slots[3] -= 1
            if target.is_dead():
                for _ in range(8): roll_d20()
            else:
                save = save_check(target, target.dex_save)
                dmg = sum(roll_d20() for _ in range(8))
                if target.name.startswith("Goblin"): dmg *= 2
                if save >= 15: dmg = (dmg + 1) // 2
                target.take_damage(dmg)
    elif beh == 20:
        if c.slots[3] > 0:
            c.slots[3] -= 1
            for _ in range(5):
                if target.is_dead(): roll_d20()
                else: target.take_damage(roll_d20() + 2)

def foo_turn(c, beh, target):
    if beh == 1:
        weapon_attack(c, c, 7, 2, 4, crit_range=19, is_melee=True)
    elif beh in[2,3,4,6,7,8,9,10,12,13,15,18,19]:
        add_melee(c, target)
        weapon_attack(c, target, 7, 2, 4, crit_range=19, is_melee=True)
        weapon_attack(c, target, 7, 2, 4, crit_range=19, is_melee=True)
    elif beh in [5,11,14]:
        trigger_oa(c)
        c.is_dodging = True
    elif beh == 16:
        if not c.used_second_wind:
            c.used_second_wind = True
            c.hp = min(c.max_hp, c.hp + roll_d20() + 5)
    elif beh == 17: trigger_oa(c)
    elif beh == 20:
        add_melee(c, target)
        weapon_attack(c, target, 7, 2, 4, crit_range=19, is_melee=True)
        weapon_attack(c, target, 7, 2, 4, crit_range=19, is_melee=True)
        if not c.used_action_surge:
            c.used_action_surge = True
            new_target = next((e for e in enemies if not e.is_dead()), None)
            if new_target:
                add_melee(c, new_target)
                weapon_attack(c, new_target, 7, 2, 4, crit_range=19, is_melee=True)
                weapon_attack(c, new_target, 7, 2, 4, crit_range=19, is_melee=True)

def ukog_turn(c, beh, target):
    if beh == 1: pass
    elif beh in [2, 11, 19]:
        add_melee(c, target)
        weapon_attack(c, target, 6, 1, 3, is_melee=True)
        weapon_attack(c, target, 6, 1, 3, is_melee=True)
    elif beh == 6:
        add_melee(c, target)
        weapon_attack(c, target, 6, 1, 3, is_melee=True)
    elif beh in[3, 5, 7, 9, 10, 12, 15, 17]:
        trigger_oa(c)
        c.is_dodging = True
    elif beh in [4, 13, 14]:
        trigger_oa(c)
        weapon_attack(c, target, 6, 1, 0, dmg_type="radiant", is_melee=False)
        weapon_attack(c, target, 6, 1, 0, dmg_type="radiant", is_melee=False)
    elif beh in [8, 16, 20]:
        add_melee(c, target)
        weapon_attack(c, target, 6, 1, 3, is_melee=True)
        weapon_attack(c, target, 6, 1, 3, is_melee=True)
        if c.ki > 0:
            c.ki -= 1
            new_target = next((e for e in enemies if not e.is_dead()), None)
            if new_target:
                add_melee(c, new_target)
                weapon_attack(c, new_target, 6, 1, 3, is_melee=True)
                weapon_attack(c, new_target, 6, 1, 3, is_melee=True)
    elif beh == 18:
        add_melee(c, target)
        hit1, _ = weapon_attack(c, target, 6, 1, 3, is_melee=True)
        used_stun = False
        if hit1 and not target.is_dead() and c.ki > 0:
            c.ki -= 1
            used_stun = True
            if save_check(target, target.con_save) < 14:
                target.is_stunned = True
                c.stunned_enemies.append(target)
        hit2, _ = weapon_attack(c, target, 6, 1, 3, is_melee=True)
        if hit2 and not target.is_dead() and c.ki > 0 and not used_stun:
            c.ki -= 1
            if save_check(target, target.con_save) < 14:
                target.is_stunned = True
                c.stunned_enemies.append(target)

def goblin_turn(c, beh, target):
    if beh == 1: weapon_attack(c, c, 4, 1, 1, is_melee=True)
    elif beh in[2, 5, 8, 12, 17, 19]:
        add_melee(c, target)
        weapon_attack(c, target, 4, 1, 1, is_melee=True)
        weapon_attack(c, target, 4, 1, 1, is_adv=-1, is_melee=True)
        global melee_pairs
        melee_pairs = {(p, n) for p, n in melee_pairs if n != c}
    elif beh in [4, 10, 14]:
        trigger_oa(c)
        old = c.name; c.name = "Goblin_Javelin"
        weapon_attack(c, target, 2, 1, -3, is_melee=False)
        c.name = old

def bulette_turn(c, beh, target):
    if beh in[1, 6, 9, 13, 20]:
        c.is_dodging = True
    elif beh in [2, 5, 7, 14, 15, 18]:
        add_melee(c, target)
        hit, is_crit = weapon_attack(c, target, 7, 0, 0, is_melee=True)
        if hit and not target.is_dead():
            save = save_check(target, target.str_save)
            if save < 16:
                dmg = sum(roll_d20() for _ in range(8 if is_crit else 4))
                target.take_damage(dmg, is_crit)
                target.skip_next = True
    elif beh in[3, 4, 8, 10, 11, 12, 16, 17, 19]:
        add_melee(c, target)
        weapon_attack(c, target, 7, 3, 4, is_melee=True)

def run_combat(enemies_list):
    global enemies, melee_pairs
    enemies = enemies_list
    melee_pairs = set()

    for p in players: p.init_total = roll_check(p, p.init_mod, is_ability_check=True)

    enemy_groups = {}
    for e in enemies:
        base_name = e.name.rstrip('1234567890')
        if base_name not in enemy_groups:
            enemy_groups[base_name] = roll_check(e, e.init_mod, is_ability_check=True)
        e.init_total = enemy_groups[base_name]

    combatants = players + enemies
    combatants.sort(key=lambda c: (-c.init_total, -c.dex_score, 0 if c.is_player else 1, c.priority))

    while True:
        if all(p.is_dead() for p in players): return False
        if all(e.is_dead() for e in enemies): return True

        for c in combatants:
            if all(p.is_dead() for p in players): return False
            if all(e.is_dead() for e in enemies): return True
            if c.is_dead(): continue

            c.can_react = True
            c.is_dodging = False
            if c.shocked:
                c.can_react = False
                c.shocked = False

            if c.name == "ukoG":
                for e in c.stunned_enemies: e.is_stunned = False
                c.stunned_enemies.clear()

            if getattr(c, 'is_stunned', False): continue
            if getattr(c, 'skip_next', False):
                c.skip_next = False
                continue

            if c.hp == 0 and c.is_player:
                ds_roll = roll_d20()
                if ds_roll == 1: c.death_fails += 2
                elif ds_roll <= 9: c.death_fails += 1
                else: c.death_successes += 1

                if c.death_successes >= 3:
                    c.hp = 1
                    c.death_successes = 0; c.death_fails = 0
                continue

            if c.is_player:
                beh = roll_d20()
                target = next((e for e in enemies if not e.is_dead()), None)
                if not target: break
                if c.name == "Rusty": rusty_turn(c, beh, target)
                elif c.name == "Foo": foo_turn(c, beh, target)
                elif c.name == "ukoG": ukog_turn(c, beh, target)
            else:
                target = get_target(players)
                beh = roll_d20()
                if c.name.startswith("Goblin"): goblin_turn(c, beh, target)
                elif c.name == "Bulette": bulette_turn(c, beh, target)

# ================= KỊCH BẢN MODULE =================
while True:
    if roll_check(rusty, rusty.cha_mod, True) >= 18: break
    if roll_check(foo, foo.cha_mod, True) >= 18: break
    if roll_check(ukog, ukog.cha_mod, True) >= 18: break

for p in players:
    if not p.is_dead() and roll_check(p, p.per_mod, is_ability_check=True) < 10:
        p.take_damage(max(0, roll_d20() - 5))

target = get_target(players)
if save_check(target, target.dex_save) < 14:
    target.take_damage(roll_d20())

for p in players:
    if not p.is_dead() and roll_check(p, p.acr_mod, is_ability_check=True) < 10:
        p.take_damage(5)

for p in players:
    if not p.is_dead() and roll_check(p, p.ath_mod, is_ability_check=True) < 10:
        p.exhaustion = 1

g1 = Entity("Goblin1", 50, 14, 2, 14, False, 1); g1.str_save = 0; g1.con_save = 0; g1.dex_save = 2
g2 = Entity("Goblin2", 50, 14, 2, 14, False, 2); g2.str_save = 0; g2.con_save = 0; g2.dex_save = 2
g3 = Entity("Goblin3", 50, 14, 2, 14, False, 3); g3.str_save = 0; g3.con_save = 0; g3.dex_save = 2
run_combat([g1, g2, g3])

for p in players:
    if not p.is_dead() and roll_check(p, p.inv_mod, is_ability_check=True) >= 10:
        p.hp = min(p.max_hp, p.hp + 20)

for p in players:
    if not p.is_dead() and roll_check(p, p.sur_mod, is_ability_check=True) < 12:
        p.take_damage(roll_d20())

b = Entity("Bulette", 150, 17, 0, 11, False, 1)
b.str_save = 4; b.con_save = 5; b.dex_save = 0
run_combat([b])

# ================= TRÍCH XUẤT FLAG =================
code =[]
current_element = roll_d20()
code.append(current_element)

while len(code) < 20:
    last_roll = 0
    for _ in range(current_element):
        last_roll = roll_d20()
    current_element = last_roll
    code.append(current_element)

formatted_code = ",".join([f"{num:02d}" for num in code])
print(f"texsaw{{{formatted_code}}}")