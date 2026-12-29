import numpy as np
from PIL import Image

# Load the image
img = Image.open('old_image.png').convert('RGB')
width, height = img.size
pixels = np.array(img)

# The table has columns: x, y, red, green. 
# Currently, the image shows them in some order.
# Let's extract the data points (x, y, R, G) from the current image.
data = []
for y in range(height):
    for x in range(width):
        r, g, b = pixels[y, x]
        data.append((x, y, r, g))

# We need to find the correct permutation of (x, y, R, G)
# to reconstruct the image.
# Usually, the goal is to find an image that looks like something meaningful.
# Since we have 4 variables, there are 4! = 24 permutations.
# However, many are just rotations/flips. 

import itertools

perms = list(itertools.permutations(range(4)))

# We will try a few likely candidates first.
# Most common: x and y were swapped with R and G.
# Let's try to map:
# New X = col_a, New Y = col_b, New R = col_c, New G = col_d

def try_permutation(p, data, w, h):
    new_img = np.zeros((256, 256, 3), dtype=np.uint8)
    for row in data:
        nx, ny, nr, ng = row[p[0]], row[p[1]], row[p[2]], row[p[3]]
        # Safety check for coordinates
        if nx < 256 and ny < 256:
            new_img[ny, nx] = [nr, ng, 0]
    return Image.fromarray(new_img)

# Let's try the swap: (R, G, x, y)
# Meaning: original x was stored in R channel, original y in G channel,
# original R in x coord, original G in y coord.
res = try_permutation((2, 3, 0, 1), data, 256, 256)
res.save('qr.png')

print("Done processing a few likely permutations.")