extends Node2D

func _ready():
    var f = load("uid://oehyajwxl0hy").instantiate()
    f.position = Vector2(-650, -120)
    f.scale = Vector2(0.1, 0.5)
    add_child(f)
