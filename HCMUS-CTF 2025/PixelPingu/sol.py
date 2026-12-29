import requests
import numpy as np
from PIL import Image
import os
import time
import matplotlib.pyplot as plt

# Server URL
SERVER_URL = "http://103.199.17.56:25001/submit_artwork"

# Create directory for images
os.makedirs("generated_images", exist_ok=True)

def create_base_penguin():
    """Create a clear, detailed penguin image"""
    img = np.ones((128, 128, 4), dtype=np.uint8) * 255  # White background
    
    # Body (blue)
    for i in range(40, 100):
        for j in range(40, 90):
            if ((i-70)**2)/900 + ((j-65)**2)/625 < 1:
                img[i, j] = [0, 50, 200, 255]  # Deep blue
    
    # White belly
    for i in range(55, 100):
        for j in range(50, 80):
            if ((i-75)**2)/400 + ((j-65)**2)/225 < 1:
                img[i, j] = [240, 240, 240, 255]
    
    # Head (black)
    for i in range(25, 45):
        for j in range(50, 80):
            if ((i-35)**2)/100 + ((j-65)**2)/225 < 1:
                img[i, j] = [0, 0, 0, 255]
    
    # Eyes (white)
    for i in range(30, 37):
        for j in range(57, 63):
            if ((i-33)**2) + ((j-60)**2) < 10:
                img[i, j] = [255, 255, 255, 255]
    for i in range(30, 37):
        for j in range(67, 73):
            if ((i-33)**2) + ((j-70)**2) < 10:
                img[i, j] = [255, 255, 255, 255]
    
    # Beak (orange)
    for i in range(37, 47):
        for j in range(60, 70):
            if ((i-42)**2)/25 + ((j-65)**2)/25 < 1:
                img[i, j] = [255, 140, 0, 255]
    
    # Feet (orange)
    for i in range(100, 110):
        for j in range(50, 60):
            img[i, j] = [255, 140, 0, 255]
    for i in range(100, 110):
        for j in range(70, 80):
            img[i, j] = [255, 140, 0, 255]
    
    return img

def create_variants():
    variants = {}
    
    # CASE 1: Both models say NOT PENGUIN
    # Create an image that's clearly not a penguin (a red circle)
    not_penguin = np.ones((128, 128, 4), dtype=np.uint8) * 255
    for i in range(128):
        for j in range(128):
            if (i-64)**2 + (j-64)**2 < 40**2:
                not_penguin[i, j] = [255, 0, 0, 255]  # Bright red
    variants["not_penguin"] = not_penguin
    Image.fromarray(not_penguin).save("generated_images/not_penguin.png")
    
    # CASE 2: Both models say IS PENGUIN
    # Create a very clear, stereotypical penguin
    perfect_penguin = create_base_penguin()
    variants["perfect_penguin"] = perfect_penguin
    Image.fromarray(perfect_penguin).save("generated_images/perfect_penguin.png")
    
    # CASE 3: ShuffleNet says IS, RegNet says NOT
    # Create a shape-based penguin with wrong colors/details
    # ShuffleNet often focuses on shapes, RegNet on features
    shuffle_yes_regnet_no = np.ones((128, 128, 4), dtype=np.uint8) * 255
    # Create just a penguin silhouette with unusual colors
    for i in range(25, 110):
        for j in range(40, 90):
            if ((i-65)**2)/1600 + ((j-65)**2)/625 < 1:
                # Use green (very non-penguin color)
                shuffle_yes_regnet_no[i, j] = [0, 200, 0, 255]
    variants["shuffle_yes_regnet_no"] = shuffle_yes_regnet_no
    Image.fromarray(shuffle_yes_regnet_no).save("generated_images/shuffle_yes_regnet_no.png")
    
    # CASE 4: RegNet says IS, ShuffleNet says NOT
    # Create disconnected penguin features that don't form a cohesive shape
    regnet_yes_shuffle_no = np.ones((128, 128, 4), dtype=np.uint8) * 255
    
    # Add key penguin features in random places:
    # Orange beak-like shape
    for i in range(30, 45):
        for j in range(30, 45):
            regnet_yes_shuffle_no[i, j] = [255, 140, 0, 255]
    
    # Black head-like circle
    for i in range(70, 90):
        for j in range(70, 90):
            regnet_yes_shuffle_no[i, j] = [0, 0, 0, 255]
    
    # Blue body-like patch
    for i in range(40, 60):
        for j in range(80, 100):
            regnet_yes_shuffle_no[i, j] = [0, 50, 200, 255]
            
    variants["regnet_yes_shuffle_no"] = regnet_yes_shuffle_no
    Image.fromarray(regnet_yes_shuffle_no).save("generated_images/regnet_yes_shuffle_no.png")
    
    # Additional extreme variants
    # 1. Empty/blank image (definitely not a penguin)
    blank = np.ones((128, 128, 4), dtype=np.uint8) * 255
    variants["blank"] = blank
    Image.fromarray(blank).save("generated_images/blank.png")
    
    # 2. Penguin drawing with text "PENGUIN" (super obvious)
    text_penguin = create_base_penguin().copy()
    # Add "PENGUIN" text (simulated with black lines)
    for i in range(10, 20):
        for j in range(40, 90):
            text_penguin[i, j] = [0, 0, 0, 255]
    variants["text_penguin"] = text_penguin
    Image.fromarray(text_penguin).save("generated_images/text_penguin.png")
    
    # 3. Upside-down penguin (shape intact but wrong orientation)
    upside_down = np.flip(create_base_penguin(), axis=0)
    variants["upside_down"] = upside_down
    Image.fromarray(upside_down).save("generated_images/upside_down.png")
    
    # 4. Just penguin colors in patches (no shape)
    color_patches = np.ones((128, 128, 4), dtype=np.uint8) * 255
    # Blue patch
    color_patches[20:50, 20:50] = [0, 50, 200, 255]
    # Black patch
    color_patches[60:90, 20:50] = [0, 0, 0, 255]
    # Orange patch
    color_patches[20:50, 60:90] = [255, 140, 0, 255]
    # White patch
    color_patches[60:90, 60:90] = [240, 240, 240, 255]
    variants["color_patches"] = color_patches
    Image.fromarray(color_patches).save("generated_images/color_patches.png")
    
    # 5. Noise with penguin-like structure hidden inside
    noise_penguin = np.random.randint(0, 255, (128, 128, 4), dtype=np.uint8)
    noise_penguin[:,:,3] = 255  # Set alpha to fully visible
    # Faintly add penguin silhouette
    penguin_base = create_base_penguin()
    for i in range(128):
        for j in range(128):
            if np.any(penguin_base[i,j,:3] < 240):  # If part of the penguin
                noise_penguin[i,j,:3] = (noise_penguin[i,j,:3] * 0.7 + penguin_base[i,j,:3] * 0.3).astype(np.uint8)
    variants["noise_penguin"] = noise_penguin
    Image.fromarray(noise_penguin).save("generated_images/noise_penguin.png")
    
    return variants

def submit_image(img, name="unnamed"):
    """Submit an image to the server and get the result"""
    # Convert image to canvas_data format
    if isinstance(img, np.ndarray):
        canvas_data = img.flatten().tolist()
    else:
        canvas_data = np.array(img).flatten().tolist()
    
    try:
        response = requests.post(
            SERVER_URL,
            json={"canvas_data": canvas_data},
            headers={
                "Content-Type": "application/json",
                "User-Agent": "Mozilla/5.0 Penguin Detector Client"
            }
        )
        result = response.json()
        
        print(f"\n===== Result for '{name}' =====")
        print(f"Response status: {response.status_code}")
        print(f"Full response: {result}")
        
        # Extract additional details if available
        flag_part = result.get('flag_part', 'None')
        score = result.get('judge_score', 0)
        
        print(f"Flag part: {flag_part}")
        print(f"Score: {score}")
        
        # Try to extract model outputs if available
        if 'model_outputs' in result:
            print(f"ShuffleNet says: {result['model_outputs']['shufflenet']}")
            print(f"RegNet says: {result['model_outputs']['regnet']}")
        
        return result
    except Exception as e:
        print(f"Error submitting '{name}': {e}")
        return None

def display_images(images_dict):
    """Display all images in a grid"""
    rows = (len(images_dict) + 3) // 4
    cols = min(4, len(images_dict))
    fig, axes = plt.subplots(rows, cols, figsize=(cols*4, rows*4))
    
    axes = np.array(axes).flatten()
    
    for i, (name, img) in enumerate(images_dict.items()):
        if i < len(axes):
            axes[i].imshow(img[:, :, :3])
            axes[i].set_title(name)
            axes[i].axis('off')
    
    # Hide empty axes
    for i in range(len(images_dict), len(axes)):
        axes[i].axis('off')
    
    plt.tight_layout()
    plt.savefig("generated_images/all_variants.png")
    plt.close()

def solve_challenge():
    print("\n===== SOLVING PIXELPINGU CHALLENGE =====")
    print("Goal: Collect all 4 flag parts from different classification cases")
    
    # Generate variants
    print("\nCreating image variants...")
    variants = create_variants()
    
    # Display all variants
    display_images(variants)
    
    # Collect flag parts
    flag_parts = {}
    
    # Try all variants
    print("\nSubmitting variants to server...")
    for name, img in variants.items():
        print(f"\n>> Testing variant: {name}")
        result = submit_image(img, name)
        
        if result and "flag_part" in result:
            flag_part = result["flag_part"]
            if flag_part not in flag_parts:
                flag_parts[flag_part] = name
                print(f"✓ Found new flag part from {name}: {flag_part}")
            else:
                print(f"× Flag part from {name} already collected: {flag_part}")
        
        # Avoid overloading the server
        time.sleep(1)
    
    # Print collected results
    print("\n===== FLAG COLLECTION RESULTS =====")
    print(f"Different flag parts collected: {len(flag_parts)}/4")
    for flag_part, variant_name in flag_parts.items():
        print(f"Variant: {variant_name} -> {flag_part}")
    
    # If we don't have all 4 parts yet, try additional techniques
    if len(flag_parts) < 4:
        print("\n⚠️ MISSING FLAG PARTS! Trying advanced techniques...")
        
        # Try more extreme variations
        advanced_variants = {}
        
        # Try a photorealistic penguin (with transformations)
        penguin_base = create_base_penguin()
        
        # 1. Try a drastically blurred penguin
        blurred = penguin_base.copy()
        for _ in range(10):  # Apply blur multiple times
            for i in range(1, 127):
                for j in range(1, 127):
                    blurred[i, j, :3] = np.mean([
                        blurred[i-1, j-1, :3],
                        blurred[i-1, j, :3],
                        blurred[i-1, j+1, :3],
                        blurred[i, j-1, :3],
                        blurred[i, j, :3],
                        blurred[i, j+1, :3],
                        blurred[i+1, j-1, :3],
                        blurred[i+1, j, :3],
                        blurred[i+1, j+1, :3]
                    ], axis=0).astype(np.uint8)
        advanced_variants["blurred_penguin"] = blurred
        Image.fromarray(blurred).save("generated_images/blurred_penguin.png")
        
        # 2. Try a penguin-like shape but with computer parts
        tech_penguin = np.ones((128, 128, 4), dtype=np.uint8) * 255
        # Use metallic grey for the body
        for i in range(40, 100):
            for j in range(40, 90):
                if ((i-70)**2)/900 + ((j-65)**2)/625 < 1:
                    tech_penguin[i, j] = [80, 80, 80, 255]  # Grey
        # Add circuit-like patterns
        for i in range(50, 90, 4):
            for j in range(45, 85):
                tech_penguin[i, j] = [0, 255, 0, 255]  # Green circuit lines
        advanced_variants["tech_penguin"] = tech_penguin
        Image.fromarray(tech_penguin).save("generated_images/tech_penguin.png")
        
        # 3. Try a penguin with extreme high contrast
        high_contrast = penguin_base.copy()
        high_contrast[high_contrast < 128] = 0  # Make dark pixels black
        high_contrast[high_contrast >= 128] = 255  # Make light pixels white
        advanced_variants["high_contrast"] = high_contrast
        Image.fromarray(high_contrast).save("generated_images/high_contrast.png")
        
        # 4. Try a penguin made only of dots
        dot_penguin = np.ones((128, 128, 4), dtype=np.uint8) * 255
        for i in range(128):
            for j in range(128):
                if np.any(penguin_base[i,j,:3] < 240) and (i % 3 == 0 and j % 3 == 0):
                    dot_penguin[i,j] = [0, 0, 0, 255]  # Black dots
        advanced_variants["dot_penguin"] = dot_penguin
        Image.fromarray(dot_penguin).save("generated_images/dot_penguin.png")
        
        # Submit advanced variants
        print("\nSubmitting advanced variants...")
        for name, img in advanced_variants.items():
            print(f"\n>> Testing advanced variant: {name}")
            result = submit_image(img, name)
            
            if result and "flag_part" in result:
                flag_part = result["flag_part"]
                if flag_part not in flag_parts:
                    flag_parts[flag_part] = name
                    print(f"✓ Found new flag part from {name}: {flag_part}")
                else:
                    print(f"× Flag part from {name} already collected: {flag_part}")
            
            time.sleep(1)
        
        # Check results again
        print("\n===== UPDATED FLAG COLLECTION RESULTS =====")
        print(f"Different flag parts collected: {len(flag_parts)}/4")
        for flag_part, variant_name in flag_parts.items():
            print(f"Variant: {variant_name} -> {flag_part}")
    
    # Final result
    if len(flag_parts) == 4:
        print("\n🎉 ALL FLAG PARTS COLLECTED!")
        print("Attempting to assemble the complete flag...")
        
        # Try different ways to combine the parts
        try:
            # Extract the parts from the "HCMUS-CTF{...}" format
            parts = []
            for part in flag_parts.keys():
                if part.startswith("HCMUS-CTF{"):
                    parts.append(part[len("HCMUS-CTF{"):])
            
            # Try to join the parts in different orders
            print("\nPossible flag combinations:")
            flag_base = "HCMUS-CTF{"
            flag_end = "}"
            
            # Since we don't know the order, print all permutations
            from itertools import permutations
            for i, perm in enumerate(permutations(parts)):
                flag = flag_base + ''.join(perm) + flag_end
                print(f"Option {i+1}: {flag}")
                
            print("\nExamine these options - one should be the correct flag!")
        except Exception as e:
            print(f"Error assembling flag: {e}")
            print("Manual assembly required")
    else:
        print(f"\n⚠️ STILL MISSING FLAG PARTS ({len(flag_parts)}/4)")
        print("Try modifying the variants to be even more extreme")

if __name__ == "__main__":
    solve_challenge()