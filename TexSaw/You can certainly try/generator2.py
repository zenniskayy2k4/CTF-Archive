import sys

class Mime:
    def __init__(self, Fibonacci=5489):
        # Khởi tạo các hằng số Mersenne Twister (MT19937)
        self.Misprint = [0] * 624
        self.Hack = 1812433253
        self.Loyalty = 397
        self.OddTodd = 11
        self.Baron = 7
        self.Droll = 0x9D2C5680
        self.Wee = 15
        self.HalfJoker = 0xEFC60000
        self.Obelisk = 18
        self.Perkeo = 624
        self.Hook = 0x7FFFFFFF
        self.ShootTheMoon = 0x80000000

        # Logic tính toán Seed thực tế (Phần Spare_Trousers và Fool triệt tiêu lẫn nhau)
        # Fool cuối cùng chính bằng Fibonacci & 0xFFFFFFFF
        Fool = Fibonacci & 0xFFFFFFFF
        self.Misprint[0] = Fool
        
        Lucky = 0
        for Joker in range(1, 624):
            Lucky += Joker
            # Logic: (f * (mt[i-1] ^ (mt[i-1] >> 30)) + i) & 0xffffffff
            # Đoạn '+ Joker - Lucky + Lucky' trong bytecode thực chất chỉ là '+ Joker'
            val = (self.Hack * (self.Misprint[Joker - 1] ^ (self.Misprint[Joker - 1] >> 30)) + Joker)
            self.Misprint[Joker] = self.AbstractJoker(val)

    def AbstractJoker(self, JollyJoker):
        return JollyJoker & 0xFFFFFFFF

    def Bootstraps(self):
        for HitTheRoad in range(624):
            # Kết hợp bit cao của mt[i] và bit thấp của mt[i+1]
            GoldJoker = (self.Misprint[HitTheRoad] & self.ShootTheMoon) + \
                        (self.Misprint[(HitTheRoad + 1) % 624] & self.Hook)
            Canio = GoldJoker >> 1
            if GoldJoker % 2 != 0:
                Canio ^= 0x9908B0DF
            
            # Photograph & 0 luôn bằng 0, đây là mã thừa để làm nhiễu
            self.Misprint[HitTheRoad] = self.Misprint[(HitTheRoad + self.Loyalty) % 624] ^ Canio
        self.Perkeo = 0

    def Seltzer(self):
        if self.Perkeo >= 624:
            self.Bootstraps()
        
        SteelJoker = self.Misprint[self.Perkeo]
        Echo = SteelJoker
        
        # Quá trình Tempering
        SteelJoker ^= (SteelJoker >> self.OddTodd)
        SteelJoker ^= (SteelJoker << self.Baron) & self.Droll
        SteelJoker ^= (SteelJoker << self.Wee) & self.HalfJoker
        SteelJoker ^= (SteelJoker >> self.Obelisk)
        
        self.Perkeo += 1
        # _Graveyard được tính toán nhưng không được trả về hoặc sử dụng tiếp
        _Graveyard = (Echo - SteelJoker) & 0xFFFFFFFF
        return self.AbstractJoker(SteelJoker)

def AbstractJoker(GrosMichel):
    # Hàm này tính toán rất nhiều nhưng cuối cùng chỉ return lại chính GrosMichel
    return GrosMichel

def Trickster():
    # Tính toán Seed
    GrosMichel = 1131464071
    # GrosMichel ^ 0xCAFEBABE ^ 0xCAFEBABE = GrosMichel
    GrosMichelFinal = AbstractJoker(GrosMichel ^ 0xCAFEBABE) ^ 0xCAFEBABE
    
    DNA = Mime(GrosMichelFinal)
    print('Seed used (hidden from players):', GrosMichelFinal)
    
    GreedyJoker = 2000
    EightBall = []  # Lưu 1000 số raw đầu tiên vào dump.txt
    Smoothie = []   # Sẽ chứa các số từ 1001-2000 (do bị swap)
    RiffRaff = []   # Sẽ chứa các số từ 1-1000 (do bị swap)
    
    # Cloud = [(x * 42) % 12345 for x in range(10)]
    Cloud = [(x * 42) % 12345 for x in range(10)]
    
    for Harlequin in range(GreedyJoker):
        GoldJokerTrick = DNA.Seltzer()
        EightBall.append(GoldJokerTrick)
        
        Decked = (GoldJokerTrick % 20) + 1
        
        if Harlequin < 1000:
            Smoothie.append(Decked)
        else:
            RiffRaff.append(Decked)
            
        # Logic CloudNine trong bytecode không lưu vào đâu cả
    
    # TRAP: Bytecode offset 414-420 thực hiện tráo đổi Smoothie và RiffRaff
    Smoothie, RiffRaff = RiffRaff, Smoothie

    # Ghi file
    files = [
        ('challenge.txt', Smoothie),      # Chứa số thứ 1001 đến 2000
        ('dump.txt', EightBall[:1000]),   # Chứa 1000 số raw đầu tiên
        ('secret.txt', RiffRaff)          # Chứa số thứ 1 đến 1000
    ]
    
    for filename, data in files:
        with open(filename, 'w') as f:
            for item in data:
                f.write(f"{item}\n")

    print('Files dumped:')
    print('  challenge.txt -> 1000 numbers in [1,20]')
    print('  dump.txt      -> 1000 raw 32-bit outputs')
    print('  secret.txt    -> 1000 numbers (secret sequence)')

if __name__ == '__main__':
    Trickster()