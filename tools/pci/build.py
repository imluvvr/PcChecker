# Builds src/rules/pci.json from public lists. Run from any folder:
#   sh tools/pci/fetch.sh <downloads>
#   python3 -I tools/pci/build.py <downloads> src/rules/pci.json
# checks.json, next to this file, holds the hand-written part. Compare the result with git diff, then run the hardware tests.
import json,re,sys,collections,os
if len(sys.argv)!=3: sys.exit('usage: build.py <folder with the downloads> <output file>')
src=data=sys.argv[1];out=sys.argv[2]
rd=lambda p:open(src+'/'+p,encoding='utf-8',errors='replace').read()
# ---- pci.ids
v={};cur=None
for l in open(data+'/pci.ids',encoding='utf-8'):
    if l.startswith('C '):break
    if l.startswith('#\tDate:'): date=l.split()[2]
    if l[0]=='#' or not l.strip():continue
    if l[0]!='\t': cur=l[:4];v[cur]=[l[6:].strip(),[]]
    elif l[1]!='\t': v[cur][1].append((l[1:5],l[7:].strip()))
def cut(s,n):
    s=s.encode('ascii','ignore').decode().replace('|','/').strip(); s=re.sub(r'\s+',' ',s)
    return s if len(s)<=n else s[:n-2].rstrip()+'..'
sfx=re.compile(r',? (Corporation|Corp\.?|Incorporated|Inc\.?|Co\.,? ?Ltd\.?|Ltd\.?|Limited|GmbH|LLC|Company|Technology Group|Technologies|AG|S\.A\.)$',re.I)
def vn(s):
    for _ in range(3): s=sfx.sub('',s).rstrip(', ')
    return cut(s,28)
vendors={k:vn(x[0]) for k,x in sorted(v.items())}
keep='8086 10de 1002 1022 14e4 1106 1b21 10ec 168c 17cb 14c3 1814 11ab 1b4b 1d6a 1969 1912 1b73 1b6f 197b 1217 1180 144d 15b7 1987 126f 1c5c 1344 c0a9 1179 1e0f 1cc1 1e49 2646 10b5 12d8 111d 1102 13f6 1000 1172 10ee 1204 1556 1aea 1af4 15ad 80ee 1414 1b36 1cd7 1cfa 1d97 1e4b 1dbe 1c58 104c 1033 1131 109e 1cc4 10b7 1186 14f1 1d87 1d17 12ab 1657 1fc9 11c1 1524 1b85 1cb8 1ed5 1ff8 1e95 2711 1f40 1f99'.split()
drop=re.compile(r'Xeon|Itanium|Performance (Monitor|Counter)|Uncore|QuickPath|QPI|UPI |Ubox|PCU |Caching Agent|Home Agent|Memory Controller Channel|Target Address|Thermal Control|Atom|Pentium( II| III|\(R\) 4| M|)\b.*Host|(8[0-6]\d|82[0-9])\d{2,3}(?!L|V|I|D|E|x|P|G)|Omni-Path|Ice Lake-(SP|DE|D)|Sapphire|Granite|Sierra|Emerald|Knights|Snow Ridge|QAT|QuickAssist|E3-1|E5|E7|Core Processor .*(Reserved|Registers)|Series .*(Reserved|SMBus)|C6\d\d|C5\d\d|5400|5520|7500|7300|3400|IXP|80960|80333|Moorestown|Medfield|Poulsbo|SR-?IOV|Virtual Function|IOP|I/OAT|CBDMA',re.I)
want=re.compile(r'Ethernet|Network|Wi-?Fi|Wireless|USB|xHCI|Thunderbolt|NVMe|SSD|Optane|Graphics|Audio|SATA|RAID|PCI Express Root Port|LPC|eSPI|MEI|HECI|Arc|Bluetooth|Volume Management|VMD|NPU',re.I)
devs={}
for k in keep:
    if k not in v: print('no vendor',k);continue
    L=[]
    for d,n in v[k][1]:
        if k=='8086' and (drop.search(n) or not want.search(n)): continue
        if k=='8086' and re.match(r'(82[34]|827)',n) and not re.search('Ether|Network|Gigabit',n): continue
        if k=='10de' and re.match(r'(NV\d|G7|C51|C61|C6[78]|CK8|MCP|nForce|G8|G9|GT2|Riva)',n): continue
        if k=='1002' and re.match(r'(R[1-6]\d|RV[1-6]|RS\d|M\d+[ /]|Rage|Mach|3D Rage|264|IXP|M1|M2|M3|Theater|SB[34]|RC4)',n): continue
        if k=='1106' and not re.search('USB|xHCI|Audio|Ethernet|1394|SATA',n): continue
        if k=='14e4' and re.search(r'NetXtreme-?E|NetXtreme II|BCM(5[0-9]{4}|470|471|33|6|4[45]0)|StrataXGS|Virtual',n): continue
        if k in('1002','10de','1022') : n=n.replace('Advanced Micro Devices','AMD')
        L.append(d+' '+cut(n,42))
    devs[k]='|'+'|'.join(L)+'|'
# ---- expected class, from the ID tables of the Linux network drivers
exp={'0200':collections.defaultdict(set),'0280':collections.defaultdict(set)}
def table(f,name):
    t=rd(f);i=t.index(name);return t[i:t.index('\n};',i)]
defs={}
for h in('igc_hw.h','igb_hw.h','e1000e_hw.h','aq_common.h','alx_reg.h'):
    for m in re.finditer(r'#define\s+(\w+)\s+0x([0-9A-Fa-f]{4})\b',rd(h)): defs[m.group(1)]=m.group(2).lower()
V={'INTEL':'8086','REALTEK':'10ec','AQUANTIA':'1d6a','ATTANSIC':'1969','MEDIATEK':'14c3'}
def add(cls,txt):
    for m in re.finditer(r'PCI_(?:V?DEVICE)\(\s*(?:PCI_VENDOR_ID_)?(\w+),\s*(\w+)\s*\)',txt):
        ven=V.get(m.group(1));d=m.group(2)
        if not ven: continue
        d=d[2:].lower() if d.startswith('0x') else defs.get(d)
        if d is None: print('unresolved',m.group(0));continue
        exp[cls][ven].add(d)
add('0200',table('r8169_main.c','rtl8169_pci_tbl[]'));add('0200',table('igc_main.c','igc_pci_tbl[]'));add('0200',table('igb_main.c','igb_pci_tbl[]'))
add('0200',table('e1000e_netdev.c','e1000_pci_tbl[]'));add('0200',table('aq_pci.c','aq_pci_tbl[]'));add('0200',table('alx_main.c','alx_pci_tbl[]'))
add('0280',table('mt7921_pci.c','mt7921_pci_device_table[]'))
for f in 'rtw8822ce rtw8821ce rtw8723de rtw8852ae rtw8852be rtw8852ce rtw8922ae rtw8851be'.split(): add('0280',rd(f+'.c'))
for m in re.finditer(r'IWL_PCI_DEVICE\(0x([0-9A-Fa-f]{4})',table('iwl_drv.c','iwl_hw_card_ids[]')): exp['0280']['8086'].add(m.group(1).lower())
expected={c:{k:' '.join(sorted(s)) for k,s in sorted(d.items())} for c,d in exp.items()}
for c,d in expected.items(): print(c,{k:len(x.split()) for k,x in d.items()})
I=lambda ids:' '.join(sorted(ids))
ser=[d for d in exp['0200']['8086'] if any(defs.get(n)==d for n in defs if re.match(r'(IGC_DEV_ID_I22[56]_(LM|V|I|IT)$|E1000_DEV_ID_I21[01]_)',n))]
print('serial scheme ids',sorted(ser))
# ---- OUIs
own={'8086':[], '10ec':[]};fp={}
for m in re.finditer(r'^([0-9A-F]{6})\s+\(base 16\)\s+(.*)$',rd('oui.txt'),re.M):
    o,n=m.group(1),m.group(2).strip()
    if re.match(r'Intel Corpor',n): own['8086'].append(o)
    elif n.startswith('REALTEK SEMICONDUCTOR'): own['10ec'].append(o)
    if re.match(r'Xilinx',n): fp[o]='Xilinx'
    elif re.match(r'Altera Corporation',n): fp[o]='Altera'
    elif re.match(r'Lattice Semiconductor',n): fp[o]='Lattice'
print({k:len(x) for k,x in own.items()},fp)
# ---- PNP vendor codes
pnp={}
for l in rd('pnp.ids').splitlines():
    a=l.split('\t')
    if len(a)==2 and re.match(r'^[A-Z@]{3}$',a[0]) and 'Invalid Vendor' not in a[1]: pnp[a[0]]=cut(sfx.sub('',a[1]),24)
seen=collections.Counter();nm=collections.defaultdict(collections.Counter)
for l in rd('edid.md').splitlines():
    p=[x.strip() for x in l.split('|')]
    if len(p)>=8 and re.match(r'^[A-Z]{3}[0-9A-F]{4}$',p[2]): seen[p[2][:3]]+=1;nm[p[2][:3]][p[1]]+=1
brand={}
for c,n in seen.items():
    b=nm[c].most_common(1)[0][0]
    if n>=5 and not b.endswith('...') and c!='ACI': brand[c]=cut(b,24)
brand['ACI']='ASUS (Ancor code)'
pnp.update(brand)
# ---- abused drivers
dr=json.load(open(data+'/loldrivers.json'))
pick={ 'iqvw64e.sys iqvw64.sys':('Intel Ethernet diagnostics driver, shipped with Intel network tools',1),'capcom.sys':('Capcom anti-tamper driver, once shipped with Street Fighter V',1),'gdrv.sys':('Gigabyte tools driver',1),
 'rtcore64.sys':('MSI Afterburner driver',0),'dbutil_2_3.sys':('Dell firmware update driver',0),'winring0.sys winring0x64.sys':('WinRing0, used by many fan and sensor tools',0),
 'asrdrv.sys asrdrv10.sys asrdrv101.sys asrdrv102.sys asrdrv103.sys asrdrv104.sys asrdrv106.sys asrdrv107.sys':('ASRock tools driver',0),'asio.sys asio64.sys asio32.sys':('ASUS tools driver',0),'atszio.sys atszio64.sys':('ASUS firmware tool driver',0),
 'mhyprot2.sys mhyprot3.sys':('Genshin Impact anti-cheat driver',0),'phymemx64.sys physmem.sys':('Physical memory access driver',0),'eneio64.sys':('ENE RGB lighting driver',0),'msio64.sys':('MSI/Patriot RGB lighting driver',0),
 'glckio2.sys':('ASUS/ASRock RGB lighting driver',0),'ntiolib_x64.sys':('MSI tools driver',0),'inpoutx64.sys':('InpOut port access driver',0),'winio64.sys':('WinIO port access driver',0),'cpuz141.sys':('CPU-Z driver',0),
 'amifldrv64.sys':('AMI BIOS flash driver',0),'nvflash.sys':('NVIDIA BIOS flash driver',0),'atillk64.sys':('ATI diagnostics driver',0),'bs_def64.sys':('Biostar tools driver',0),'rwdrv.sys':('RW-Everything driver',0),'directio64.sys':('PassMark tools driver',0),
 'kprocesshacker.sys':('Process Hacker driver',0)}
drivers=[]
for tags,(note,mp) in pick.items():
    T=tags.split();hs=set();cats=set()
    for e in dr:
        if e.get('Category')!='vulnerable driver':continue
        if any(t.lower() in T for t in e.get('Tags') or []):
            for s in e.get('KnownVulnerableSamples') or []:
                h=(s.get('SHA256') or '').lower()
                if re.match(r'^[0-9a-f]{64}$',h):hs.add(h)
    print(tags,len(hs));drivers.append({'names':T,'note':note,'mapper':bool(mp),'sha256':sorted(hs)})
cfg=json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'checks.json')))
o={'source':'pci.ids '+date+' (pci-ids.ucw.cz, BSD-3-Clause), IEEE OUI list, PNP ID list, linuxhw/EDID, Linux driver ID tables, loldrivers.io'}
o['date']=date
o.update(cfg)
o['serialFromMac']={'8086':I(ser)}
o['expectedClass']=expected
o['fpgaOuis']=fp;o['chipOuis']={k:' '.join(sorted(x)) for k,x in own.items()}
pk=lambda d:'|'+'|'.join(k+' '+x for k,x in sorted(d.items()))+'|'
o['pnp']=pk(pnp);o['drivers']=drivers;o['vendors']=pk(vendors);o['devices']=devs
s='{\n'+',\n'.join(json.dumps(k)+': '+json.dumps(x,separators=(',',':')) for k,x in o.items())+'\n}\n'
s=re.sub(r'(?<=\}),(?=\{"names")',',\n',s)
json.loads(s);s.encode('ascii');open(out,'w',newline='\n').write(s)
print('bytes',len(s),{k:len(json.dumps(x)) for k,x in o.items()});print({k:len(x) for k,x in devs.items() if len(x)>8000})
