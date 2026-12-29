ct = 'cqsWvloGoWfGsv|LXS4e`YEI4E5EmJuL`ExB2Fuuii`qSV5LoLeUpbnH"W~n'

flag = ''.join(
    chr(ord(ct[i]) - 1)
    for i in range(0, len(ct), 2)
)

print(flag)