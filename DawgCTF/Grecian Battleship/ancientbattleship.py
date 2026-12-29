# Source Generated with Decompyle++
# File: battleship.pyc (Python 3.9)

import tkinter as tk
from tkinter import messagebox
import random
import sys
GRID_SIZE = 5
SHIPS = {
    'Carrier': 2,
    'Submarine': 2,
    'Destroyer': 2,
    'Patrol Boat': 2 }
AERO_BLUE = '#d0e8f2'
AERO_GLASS = '#0078d7'
WATER_COLOR = '#e1f5fe'
SHIP_COLOR = '#4caf50'
HIT_COLOR = '#e81123'
MISS_COLOR = '#9e9e9e'

class BattleshipGame:
    
    def __init__(self, root):
        self.root = root
        self.root.title('You Captured my Battleship!')
        self.root.configure(AERO_BLUE, **('bg',))
        self.move_script = [
            (2, 4),
            (2, 3),
            (2, 1),
            (0, 0),
            (1, 1),
            (3, 1),
            (3, 4),
            (2, 2),
            (0, 4),
            (3, 3)]
        self.script_index = 0
        self.player_board = (lambda .0: [ [
0] * GRID_SIZE for _ in .0 ])(range(GRID_SIZE))
        self.ai_board = (lambda .0: [ [
0] * GRID_SIZE for _ in .0 ])(range(GRID_SIZE))
        self.current_turn = 'Player'
        self.player_health = sum(SHIPS.values())
        self.ai_health = sum(SHIPS.values())
        self.game_over = False
        self.setup_ui()
        self.place_ships(self.player_board)
        self.place_ships(self.ai_board)
        self.update_player_grid()

    
    def setup_ui(self):
        self.info_frame = tk.Frame(self.root, AERO_BLUE, **('bg',))
        self.info_frame.pack(10, **('pady',))
        self.turn_label = tk.Label(self.info_frame, 'Your Turn', ('Segoe UI', 14, 'bold'), AERO_BLUE, AERO_GLASS, **('text', 'font', 'bg', 'fg'))
        self.turn_label.pack()
        self.player_score_label = tk.Label(self.info_frame, f'''Your Health: {self.player_health}''', ('Segoe UI', 10), AERO_BLUE, **('text', 'font', 'bg'))
        self.player_score_label.pack(tk.LEFT, 20, **('side', 'padx'))
        self.ai_score_label = tk.Label(self.info_frame, f'''AI Health: {self.ai_health}''', ('Segoe UI', 10), AERO_BLUE, **('text', 'font', 'bg'))
        self.ai_score_label.pack(tk.RIGHT, 20, **('side', 'padx'))
        self.grid_frame = tk.Frame(self.root, AERO_BLUE, **('bg',))
        self.grid_frame.pack(20, 10, **('padx', 'pady'))
        tk.Label(self.grid_frame, 'PLAYER SECTOR', ('Segoe UI', 8, 'bold'), AERO_BLUE, '#555555', **('text', 'font', 'bg', 'fg')).grid(0, 0, **('row', 'column'))
        tk.Label(self.grid_frame, 'ENEMY SECTOR', ('Segoe UI', 8, 'bold'), AERO_BLUE, '#555555', **('text', 'font', 'bg', 'fg')).grid(0, 1, **('row', 'column'))
        self.p_canvas = tk.Frame(self.grid_frame, AERO_BLUE, **('bg',))
        self.p_canvas.grid(1, 0, 10, **('row', 'column', 'padx'))
        self.a_canvas = tk.Frame(self.grid_frame, AERO_BLUE, **('bg',))
        self.a_canvas.grid(1, 1, 10, **('row', 'column', 'padx'))
        self.player_buttons = []
        self.ai_buttons = []
        for r in range(GRID_SIZE):
            p_row = []
            a_row = []
            for c in range(GRID_SIZE):
                pb = tk.Button(self.p_canvas, '', 4, 2, WATER_COLOR, 'flat', 1, 'disabled', **('text', 'width', 'height', 'bg', 'relief', 'highlightthickness', 'state'))
                pb.grid(r, c, 1, 1, **('row', 'column', 'padx', 'pady'))
                p_row.append(pb)
                ab = None(None, None, None, None, None, None, None, (lambda row = tk.Button, col = self.a_canvas: self.player_click(row, col)), **('text', 'width', 'height', 'bg', 'relief', 'highlightthickness', 'command'))
                ab.grid(r, c, 1, 1, **('row', 'column', 'padx', 'pady'))
                a_row.append(ab)
            self.player_buttons.append(p_row)
            self.ai_buttons.append(a_row)

    
    def player_click(self, r, c):
        if self.current_turn != 'Player' or self.game_over:
            return None
        btn = None.ai_buttons[r][c]
        if btn.cget('state') == tk.DISABLED:
            return None
        if None.ai_board[r][c] == 1:
            self.ai_board[r][c] = 2
            self.ai_health -= 1
            btn.config(HIT_COLOR, tk.DISABLED, **('bg', 'state'))
            self.ai_score_label.config(f'''AI Health: {self.ai_health}''', **('text',))

    
    def ai_turn_with_delay(self):
        self.current_turn = 'AI'
        self.turn_label.config('AI Thinking...', '#555555', **('text', 'fg'))
        self.root.after(800, self.ai_turn)

    
    def ai_turn(self):
        if self.game_over:
            return None
        hit = self.player_board[r][c] == 1

    
    def place_ships(self, board):
        for ship_name, length in SHIPS.items():
            placed = False
            if not placed:
                r = random.randint(0, GRID_SIZE - 1)
                c = random.randint(0, GRID_SIZE - 1)
                direction = random.choice([
                    'H',
                    'V'])
                if self.can_place(board, r, c, length, direction):
                    for i in range(length):
                        if direction == 'H':
                            board[r][c + i] = 1
                            continue
                        board[r + i][c] = 1
                    placed = True
                    continue
                    continue
                    return None

    
    def can_place(self, board, r, c, length, direction):
        if direction == 'H':
            if c + length > GRID_SIZE:
                return False
            return None((lambda .0 = None: for i in .0:
board[r][c + i] == 0)(range(length)))
        if None + length > GRID_SIZE:
            return False
        return None((lambda .0 = None: for i in .0:
board[r + i][c] == 0)(range(length)))

    
    def update_player_grid(self):
        for r in range(GRID_SIZE):
            for c in range(GRID_SIZE):
                if self.player_board[r][c] == 1:
                    self.player_buttons[r][c].config(SHIP_COLOR, **('bg',))
                    continue
                    continue
                    return None

    
    def end_game(self, result):
        self.game_over = True
        self.turn_label.config(f'''GAME OVER: {result}''', **('text',))
        messagebox.showinfo('Result', f'''Game Finished: {result}''')


if __name__ == '__main__':
    root = tk.Tk()
    root.option_add('*Font', 'SegoeUI 9')
    game = BattleshipGame(root)
    root.mainloop()
