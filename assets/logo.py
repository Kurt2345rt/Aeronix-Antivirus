from PIL import Image, ImageDraw
S=1024
def sc(p): return [(x*S/100,y*S/100) for x,y in p]
img=Image.new('RGBA',(S,S),(0,0,0,0))
outer=sc([(50,3),(91,17),(87,58),(73,80),(50,97),(27,80),(13,58),(9,17)])
inner=sc([(50,12),(82.5,23),(79.5,56),(68,74),(50,87.5),(32,74),(20.5,56),(17.5,23)])
grad=Image.new('RGBA',(S,S))
g=ImageDraw.Draw(grad)
for y in range(S):
    t=y/S
    g.line([(0,y),(S,y)],fill=(int(34+(37-34)*t),int(211+(99-211)*t),int(238+(235-238)*t),255))
m=Image.new('L',(S,S),0); ImageDraw.Draw(m).polygon(outer,fill=255)
img.paste(grad,(0,0),m)
d=ImageDraw.Draw(img)
d.polygon(inner,fill=(11,18,32,255))
# letter A with a check-mark crossbar
d.polygon(sc([(45,24),(55,24),(73,70),(62,70),(50,38),(38,70),(27,70)]),fill=(248,250,252,255))
d.line(sc([(38,57),(48,66),(68,46)]),fill=(16,185,129,255),width=int(S*.075),joint='curve')
img.resize((256,256),Image.LANCZOS).save('assets/logo.png')
img.resize((256,256),Image.LANCZOS).save('assets/aeronix.ico',sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)])
