from PIL import Image
img = Image.open("valid_nodes.pbm")
img = img.resize((img.size[0]*8, img.size[1]*8), Image.NEAREST)
img.save("valid_nodes.png")