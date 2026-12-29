from PIL import Image, ImageChops
img1 = Image.open("cam_300.jpg")
img2 = Image.open("cam_301.jpg")
diff = ImageChops.difference(img1, img2)
diff.show()