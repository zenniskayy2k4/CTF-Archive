from pathlib import Path

import imageio.v3 as iio
import imageio.v2 as imageio
from PIL import Image, ImageDraw


VIDEO = Path("kho_ga.mp4")
OUT_DIR = Path("frames")
TIMES = [0, 5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60, 65, 70]


def main():
    OUT_DIR.mkdir(exist_ok=True)
    reader = imageio.get_reader(str(VIDEO), "ffmpeg")
    meta = reader.get_meta_data()
    fps = meta["fps"]
    thumbs = []
    for idx, second in enumerate(TIMES):
        frame = reader.get_data(int(second * fps))
        img = Image.fromarray(frame).resize((240, 135))
        draw = ImageDraw.Draw(img)
        draw.rectangle((0, 0, 42, 18), fill="black")
        draw.text((4, 3), f"{second}s", fill="white")
        path = OUT_DIR / f"frame_{second:02d}.jpg"
        img.save(path, quality=90)
        thumbs.append(img)

    sheet = Image.new("RGB", (240 * 3, 135 * 5), "white")
    for idx, img in enumerate(thumbs):
        sheet.paste(img, ((idx % 3) * 240, (idx // 3) * 135))
    sheet.save("kho_ga_contact_sheet.jpg", quality=92)


if __name__ == "__main__":
    main()
