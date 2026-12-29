import dns.query
import dns.message
import dns.rdatatype

def solve():
    # IP bạn đã tìm được từ linksnsec.ctf.ritsec.club
    server = '129.21.21.95' 
    start_domain = 'linksnsec.stellasec.com'
    current = start_domain
    seen = set()
    
    longest_content = ""
    longest_domain = ""

    print(f"[*] Bat dau truy tim kho bau tai: {start_domain}...")

    while current not in seen:
        seen.add(current)
        
        # 1. Truy vấn NSEC để tìm domain tiếp theo
        msg = dns.message.make_query(current, dns.rdatatype.NSEC)
        try:
            response = dns.query.tcp(msg, server, timeout=10)
            next_domain = None
            
            # Tim ban ghi NSEC trong Answer hoac Authority section
            for rrset in response.answer + response.authority:
                if rrset.rdtype == dns.rdatatype.NSEC:
                    next_domain = rrset[0].next.to_text().rstrip('.')
                    break
            
            # 2. Truy vấn TXT để lấy nội dung fragment
            txt_msg = dns.message.make_query(current, dns.rdatatype.TXT)
            txt_resp = dns.query.tcp(txt_msg, server, timeout=10)
            
            for rrset in txt_resp.answer:
                if rrset.rdtype == dns.rdatatype.TXT:
                    # Ghep cac phan cua TXT record lai
                    content = "".join([t.decode() for t in rrset[0].strings])
                    length = len(content)
                    print(f"[+] Found: {current} | Length: {length}")
                    
                    # Kiem tra xem co phai ban ghi dai nhat khong
                    if length > len(longest_content):
                        longest_content = content
                        longest_domain = current
            
            if not next_domain or next_domain == start_domain:
                print("[*] Da di het mot vong zone.")
                break
                
            current = next_domain
            
        except Exception as e:
            print(f"[!] Loi tai {current}: {e}")
            break

    print("\n" + "="*50)
    print("KHO BAU TIM THAY (BAN GHI DAI NHAT):")
    print(f"Domain: {longest_domain}")
    print(f"Do dai: {len(longest_content)}")
    print(f"Noi dung: {longest_content}")
    print("="*50)

if __name__ == "__main__":
    solve()