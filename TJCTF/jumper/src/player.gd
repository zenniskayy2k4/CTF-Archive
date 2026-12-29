extends CharacterBody2D

var jump_input: bool = false
var can_jump = false

const SPEED = 200
const JUMP_VELOCITY = 370
const GRAVITY = 10

func _physics_process(_delta):
    if position.y > 250:
        position = Vector2(-650, 0)
        velocity = Vector2.ZERO
    if Input.is_action_just_pressed("mega_jump") and is_on_floor():
        velocity.y -= 500
    if Input.is_action_just_pressed("jump"):
        jump_input = true
        $JumpBuffer.start()
    if is_on_floor():
        can_jump = true
        $CoyoteTime.start()
    else:
        velocity.y += GRAVITY
    if jump_input and can_jump:
        jump_input = false

        velocity.y = - JUMP_VELOCITY
    var direction = 0
    if Input.is_action_pressed("right"):
        direction += 1
    if Input.is_action_pressed("left"):
        direction += -1
    velocity.x = direction * SPEED
    move_and_slide()

func _on_coyote_time_timeout() -> void :
    can_jump = false


func _on_jump_buffer_timeout() -> void :
    jump_input = false
