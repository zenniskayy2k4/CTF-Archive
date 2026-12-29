import asyncio
import websockets
import json
import requests
import hmac
import hashlib
import rainbet # Imports the provided challenge file

URL = "https://rainbet.challs.umdctf.io"
WS_URL = "wss://rainbet.challs.umdctf.io/ws"

def sign_view(secret_hex, view_str):
    """Replicates the frontend hmacHex logic to sign our moves."""
    secret_bytes = bytes.fromhex(secret_hex)
    return hmac.new(secret_bytes, view_str.encode(), hashlib.sha256).hexdigest()

async def solve():
    print("[*] Starting new session...")
    session = requests.Session()
    
    # Reset just in case there's a stale complete session
    session.post(f"{URL}/api/reset")
    
    resp = session.get(f"{URL}/api/sessioninfo")
    info = resp.json()
    
    sid = info["session_id"]
    secret = info["secret"]
    
    # Extract cookies to authenticate our websocket
    cookies = session.cookies.get_dict()
    cookie_str = "; ".join([f"{k}={v}" for k, v in cookies.items()])
    
    print("[*] Connecting to WebSocket...")
    async with websockets.connect(WS_URL, extra_headers={"Cookie": cookie_str}) as ws:
        hello = json.loads(await ws.recv())
        streak = hello["streak"]
        
        while streak < 25:
            print(f"[*] Playing streak {streak} (Target: 25)...")
            
            # Use the local WASM module to peek into the future
            local_game = rainbet.generate_game(sid, streak)
            result_msg = None
            
            if local_game["type"] == "mines":
                grid_size = local_game["grid_size"]
                num_mines = local_game["num_mines"]
                mines = set(local_game["mines"])
                
                revealed = []
                # Calculate exactly which tiles are safe to click
                safe_tiles = [i for i in range(grid_size**2) if i not in mines]
                
                for tile in safe_tiles:
                    rev_str = ",".join(map(str, sorted(revealed)))
                    view = f"mines:{streak}:{grid_size}:{num_mines}:{rev_str}"
                    sig = sign_view(secret, view)
                    
                    await ws.send(json.dumps({
                        "action": "reveal",
                        "view": view,
                        "sig": sig,
                        "tile": tile
                    }))
                    
                    # Wait for the server to acknowledge the state change
                    while True:
                        msg = json.loads(await ws.recv())
                        if msg["kind"] == "state":
                            revealed.append(tile)
                            break
                        elif msg["kind"] == "result":
                            result_msg = msg # Game ended/auto-cashed out
                            break
                        elif msg["kind"] == "error":
                            print(f"[!] Error: {msg}")
                            return
                    
                    if result_msg:
                        break
                        
                # Manually cash out if the server didn't automatically end the game
                if not result_msg:
                    rev_str = ",".join(map(str, sorted(revealed)))
                    view = f"mines:{streak}:{grid_size}:{num_mines}:{rev_str}"
                    sig = sign_view(secret, view)
                    await ws.send(json.dumps({
                        "action": "cashout",
                        "view": view,
                        "sig": sig
                    }))
                    
                    while True:
                        msg = json.loads(await ws.recv())
                        if msg["kind"] == "result":
                            result_msg = msg
                            break

            elif local_game["type"] == "chicken":
                # Find exactly how far we can safely walk
                max_safe = rainbet.max_safe_steps(local_game["cars"])
                crossed = 0
                
                for _ in range(max_safe):
                    view = f"chicken:{streak}:24:{crossed}"
                    sig = sign_view(secret, view)
                    
                    await ws.send(json.dumps({
                        "action": "cross",
                        "view": view,
                        "sig": sig
                    }))
                    
                    while True:
                        msg = json.loads(await ws.recv())
                        if msg["kind"] == "state":
                            crossed += 1
                            break
                        elif msg["kind"] == "result":
                            result_msg = msg
                            break
                        elif msg["kind"] == "error":
                            print(f"[!] Error: {msg}")
                            return
                            
                    if result_msg:
                        break
                        
                if not result_msg:
                    view = f"chicken:{streak}:24:{crossed}"
                    sig = sign_view(secret, view)
                    await ws.send(json.dumps({
                        "action": "cashout",
                        "view": view,
                        "sig": sig
                    }))
                    
                    while True:
                        msg = json.loads(await ws.recv())
                        if msg["kind"] == "result":
                            result_msg = msg
                            break

            # Handle server updates for the next loop iteration
            if result_msg.get("session_id"):
                sid = result_msg["session_id"]
            if result_msg.get("secret"):
                secret = result_msg["secret"]
                
            if result_msg.get("flag"):
                print("\n" + "="*40)
                print(f"FLAG: {result_msg['flag']}")
                print("="*40)
                break
                
            if result_msg.get("result") == "win":
                if result_msg.get("next_game"):
                    streak = result_msg["next_game"]["streak"]
                else:
                    break
            else:
                print(f"[!] Lost or ended early: {result_msg}")
                break

if __name__ == "__main__":
    asyncio.run(solve())