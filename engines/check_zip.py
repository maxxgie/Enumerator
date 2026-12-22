import os
size = os.path.getsize('katana.zip')
print(f'Size: {size}')
with open('katana.zip','rb') as f:
    sig = f.read(4)
print(f'Signature: {sig}')
print(f'Is ZIP: {sig == b"PK\x03\x04"}')
