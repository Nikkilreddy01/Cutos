"""Fix NaN/Inf in CIC-IDS2018 Flow Byts/s and Flow Pkts/s columns.
Uses chunked processing to handle the 3.9GB file."""
import os, glob
import numpy as np

BASE = r'C:\CLIF\agents\Data\Latest_Dataset\10_IDS_IPS\CIC-IDS2018'

def fix_file(fp):
    fn = os.path.basename(fp)
    tmp = fp + '.fixing'
    fixed = 0
    
    with open(fp, 'r', errors='replace') as fin, open(tmp, 'w', newline='') as fout:
        header = fin.readline()
        fout.write(header)
        
        cols = header.strip().split(',')
        try:
            byts_idx = cols.index('Flow Byts/s')
            pkts_idx = cols.index('Flow Pkts/s')
        except ValueError:
            print(f'  {fn}: columns not found, skipping')
            os.remove(tmp)
            return 0
        
        for line in fin:
            parts = line.strip().split(',')
            if len(parts) != len(cols):
                fout.write(line)
                continue
            
            changed = False
            for idx in [byts_idx, pkts_idx]:
                val = parts[idx].strip()
                if val == '' or val.lower() == 'nan' or val.lower() == 'inf' or val.lower() == '-inf' or val == 'Infinity':
                    parts[idx] = '0'
                    changed = True
                    fixed += 1
                else:
                    try:
                        fv = float(val)
                        if np.isinf(fv) or np.isnan(fv):
                            parts[idx] = '0'
                            changed = True
                            fixed += 1
                    except ValueError:
                        pass
            
            if changed:
                fout.write(','.join(parts) + '\n')
            else:
                fout.write(line)
    
    os.remove(fp)
    os.rename(tmp, fp)
    return fixed

files = sorted(glob.glob(os.path.join(BASE, '*.csv')))
print(f'{len(files)} CSV files to process')

total = 0
for fp in files:
    fn = os.path.basename(fp)
    sz = os.path.getsize(fp) / 1024 / 1024
    print(f'Processing {fn} ({sz:.0f} MB)...', end=' ', flush=True)
    n = fix_file(fp)
    total += n
    print(f'{n} cells fixed')

print(f'\nTotal cells fixed: {total}')
