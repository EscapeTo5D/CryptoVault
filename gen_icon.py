# -*- coding: utf-8 -*-
"""生成应用图标: 蓝底金色挂锁"""
from PIL import Image, ImageDraw

BLUE = (28, 63, 140, 255)
GOLD = (247, 197, 66, 255)

img = Image.new("RGBA", (256, 256), (0, 0, 0, 0))
d = ImageDraw.Draw(img)
d.rounded_rectangle([6, 6, 250, 250], radius=52, fill=BLUE)
# 锁环
d.arc([88, 42, 168, 130], start=180, end=360, fill=GOLD, width=20)
# 锁体
d.rounded_rectangle([72, 112, 184, 212], radius=18, fill=GOLD)
# 锁孔
d.ellipse([116, 146, 140, 170], fill=BLUE)
d.rectangle([121, 158, 135, 190], fill=BLUE)

img.save("icon.ico", sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)])
print("icon.ico saved")
