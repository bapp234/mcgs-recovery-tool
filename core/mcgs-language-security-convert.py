#!/usr/bin/env python3
"""Reverse-convert MCGS runtime language/security/version objects.

Pure-runtime results:
- language_0/language_1 -> MCGSLINGUIST entries for lang 0/1 (exact texts).
  Other editor languages are not compiled into runtime; they can be borrowed
  from a 3.3.6 linguist skeleton/template with --linguist-template.
- language_font -> 75 font records (no separate editor System blob).
- MCGS_GROUPUSER -> SecurityGroup/SecurityUser rows. The runtime password
  field is a 32-char lowercase-hex digest (128-bit, no salt field in the
  record); editor strPassword is VarWChar(32), the same length. By default
  the digest is deliberately not emitted (empty strPassword, as in the
  paired sample where it is NULL). --keep-password-hash passes the digest
  through verbatim so a rebuilt project can keep the old login IF McgsPro
  treats strPassword as that digest; that is not yet proven (sample NULL
  vs runtime digest), so it stays opt-in. Output JSON then contains the
  digest: treat it as a credential, never commit/print it.
- MCGS_VERSION -> System MCGSVER blob (UTF-16LE + NUL), byte-exact.
- MCGS_EXPIRY=0 / MCGS_PROJECTIDENTIFY -> parsed metadata only; the editor
  MCGSEXPIRY blob contains editor-side values not present in runtime.
"""
import argparse, configparser, csv, json, re, struct
from pathlib import Path

FACE_LOCALIZED = {
    "Microsoft YaHei": "微软雅黑",
    "SimSun": "宋体",
    "NSimSun": "新宋体",
    "SimHei": "黑体",
    "KaiTi": "楷体",
    "FangSong": "仿宋",
    "Microsoft JhengHei": "微軟正黑體",
}

class Cur:
    def __init__(self,b,p=0): self.b=b; self.p=p
    def take(self,n):
        x=self.b[self.p:self.p+n]
        if len(x)!=n: raise ValueError('EOF')
        self.p+=n; return x
    def u32(self): return struct.unpack('<I',self.take(4))[0]
    def i32(self): return struct.unpack('<i',self.take(4))[0]
    def text(self): return self.take(self.u32()).decode('utf-8')
    def done(self):
        if self.p!=len(self.b): raise ValueError(f'parsed {self.p}/{len(self.b)}')

def editor_text(s):
    raw=s.encode('utf-16le'); n=len(raw)//2
    if n<0xff: return b'\xff\xfe\xff'+bytes([n])+raw
    return b'\xff\xfe\xff\xff'+struct.pack('<H',n)+raw

def read_editor_text(b,p):
    if b[p:p+3]!=b'\xff\xfe\xff': raise ValueError(f'bad MFC text at {p}')
    n=b[p+3]; p+=4
    if n==0xff: n=struct.unpack_from('<H',b,p)[0]; p+=2
    return b[p:p+2*n].decode('utf-16le'),p+2*n

def parse_runtime_language(b):
    c=Cur(b); out=[]
    for _ in range(c.u32()):
        i=c.u32(); out.append((i,c.text()))
    c.done(); return out

def parse_linguist_template(b):
    """Return (header_words, defs, {id:{lang:text}}, tail)."""
    # Editor sample header is 8 words; skeleton seed header is 7 words.
    # Language definitions start with MFC text after the header.
    for words in (8,7):
        try:
            p=words*4; defs=[]
            for i in range(12):
                lang=0 if i==0 else struct.unpack_from('<i',b,p)[0]
                if i: p+=4
                name,p=read_editor_text(b,p); f1,p=read_editor_text(b,p)
                a=struct.unpack_from('<ii',b,p); p+=8
                f2,p=read_editor_text(b,p); d=struct.unpack_from('<ii',b,p); p+=8
                defs.append((lang,name,f1,a,f2,d))
            cnt=struct.unpack_from('<I',b,p)[0]; p+=4; entries={}
            for _ in range(cnt):
                i,lc=struct.unpack_from('<II',b,p); p+=8; vals={}
                for _ in range(lc):
                    lang=struct.unpack_from('<i',b,p)[0]; p+=4
                    vals[lang],p=read_editor_text(b,p)
                entries[i]=vals
            return struct.unpack_from('<%dI'%words,b),defs,entries,b[p:]
        except Exception:
            continue
    raise ValueError('unsupported linguist template')

# Editor 3.3.6 language definitions observed in the paired sample. Runtime
# does not carry these; a template can override them.
EDITOR_DEFS=[
 (0,'中文','微软雅黑',(100,-1),'微软雅黑',(100,-1)),
 (1,'English','Times New Roman',(100,-1),'Times New Roman',(100,-1)),
 (1001,'繁體','微软雅黑',(100,-1),'微软雅黑',(100,-1)),
 (1002,'Japanese','MS Mincho',(100,-1),'MS Gothic',(100,-1)),
 (1003,'Korean','Gulim',(100,-1),'Malgun Gothic',(100,-1)),
 (1004,'German','Arial',(100,-1),'Arial',(100,-1)),
 (1005,'Spanish','Arial',(100,-1),'Arial',(100,-1)),
 (1006,'Russian','Arial',(100,-1),'Arial',(100,-1)),
 (1007,'French','Arial',(100,-1),'Arial',(100,-1)),
 (1008,'Portugal','Arial',(100,-1),'Arial',(100,-1)),
 (1009,'Italy','Arial',(100,-1),'Arial',(100,-1)),
 (1010,'Thai','Microsoft Sans Serif',(150,-1),'Angsana New',(150,-1)),
]
LANG_ORDER=[d[0] for d in EDITOR_DEFS]

def parse_lan_setup(objects_dir):
    """Read lan_setup.ini -> {lang_id: (name, font_inbuilt, scale_inbuilt, font, scale)}."""
    ini = Path(objects_dir) / 'lan_setup.ini'
    if not ini.is_file():
        return {}
    cp = configparser.ConfigParser()
    try:
        cp.read(ini, encoding='utf-8')
    except Exception:
        return {}
    out = {}
    for sec in cp.sections():
        m = re.fullmatch(r'language(\d+)', sec.strip())
        if not m:
            continue
        lid = int(m.group(1))
        name = cp.get(sec, 'name', fallback=f'Language{lid}').strip().strip('"')
        f_inbuilt = cp.get(sec, 'font_inbuilt', fallback='Times New Roman').strip().strip('"')
        f_main = cp.get(sec, 'font', fallback='Times New Roman').strip().strip('"')
        try:
            s_inbuilt = int(cp.get(sec, 'scale_inbuilt', fallback='100').strip())
        except ValueError:
            s_inbuilt = 100
        try:
            s_main = int(cp.get(sec, 'scale', fallback='100').strip())
        except ValueError:
            s_main = 100
        out[lid] = (
            name or f'Language{lid}',
            FACE_LOCALIZED.get(f_inbuilt, f_inbuilt),
            s_inbuilt,
            FACE_LOCALIZED.get(f_main, f_main),
            s_main,
        )
    return out


def build_linguist(lang0,lang1,template=None,current_lang=0,extra_langs=None,lan_setup=None):
    extra={}; defs=list(EDITOR_DEFS)
    if template:
        _,_,extra,_=parse_linguist_template(template)
    m0,m1=dict(lang0),dict(lang1)
    if set(m0)!=set(m1): raise ValueError('language_0/1 id sets differ')
    active_langs=[0,1]+sorted(extra_langs.keys()) if extra_langs else [0,1]
    if extra_langs:
        setup = lan_setup or {}
        for lid in sorted(extra_langs.keys()):
            if lid in setup:
                lname, f_inb, s_inb, f_main, s_main = setup[lid]
                defs.append((lid, lname, f_inb, (s_inb, -1), f_main, (s_main, -1)))
            else:
                defs.append((lid, f'Language{lid}', 'Times New Roman', (100, -1), 'Times New Roman', (100, -1)))
    out=bytearray(struct.pack('<fIII',1.0,0,current_lang,len(active_langs)))
    for lid in active_langs:
        out+=struct.pack('<I',lid)
    out+=struct.pack('<I',len(defs))
    for lang,name,f1,a,f2,d in defs:
        out+=struct.pack('<i',lang)
        out+=editor_text(name)+editor_text(f1)+struct.pack('<ii',*a)
        out+=editor_text(f2)+struct.pack('<ii',*d)
    lang_order=[d[0] for d in defs]
    extra_maps={lid:dict(rows) for lid,rows in (extra_langs or {}).items()}
    ids=[i for i,_ in lang0]
    out+=struct.pack('<I',len(ids))
    for i in ids:
        vals={0:m0[i],1:m1[i]}
        for lid,emap in extra_maps.items():
            vals[lid]=emap.get(i,m0[i])
        # Paired-sample layout: ids 0-324, 331-3068 and >=11246 carry all
        # 12 languages (extra values from template, else empty); ids
        # 325-330 and 10000-11245 carry only compiled languages 0/1.
        # Id 10 omits language 1004.
        if template and (i<=324 or 331<=i<=3068 or i>=11246):
            for lang in LANG_ORDER[2:]:
                vals[lang]=extra.get(i,{}).get(lang,'')
            if i==10: vals.pop(1004,None)
        out+=struct.pack('<II',i,len(vals))
        for lang in lang_order:
            if lang in vals:
                out+=struct.pack('<i',lang)+editor_text(vals[lang])
    next_custom_id=max([2]+[lid+1 for lid in active_langs if 2<=lid<1000])
    out+=struct.pack('<I',next_custom_id)
    return bytes(out)

def parse_font(b):
    c=Cur(b); recs=[]
    for _ in range(c.u32()):
        font_id=c.i32(); log=c.take(60)
        height,width,esc,orient,weight=struct.unpack_from('<iiiii',log)
        face=log[28:60].split(b'\0')[0].decode('utf-8','replace')
        recs.append(dict(id=font_id,height=height,width=width,weight=weight,
                         face=face,logfont_hex=log.hex()))
    c.done(); return recs

def parse_groupuser(b,keep_password_hash=False):
    c=Cur(b); groups=[]
    for _ in range(c.u32()):
        i=c.u32(); name=c.text(); note=c.text()
        tail=[c.i32() for _ in range(5)]
        # Reproduce paired editor CSV note encoding exactly.
        suffix='\tfffeff0000000000' if name else '\t0000000000'
        groups.append(dict(iID=i,strName=name,strNote=note+suffix,
                           iTemp1=tail[0],iTemp2=tail[1],_tail=tail))
    users=[]
    for _ in range(c.u32()):
        i=c.u32(); name=c.text(); digest=c.text(); note=c.text()
        tail=[c.i32() for _ in range(3)]
        # Pass through only the observed digest shape; anything else is
        # dropped rather than risk writing plaintext into the project.
        keep=keep_password_hash and len(digest)==32 and \
            all(ch in '0123456789abcdef' for ch in digest)
        users.append(dict(iID=i,strName=name,
                          strPassword=digest if keep else '',strNote=note,
                          iTemp1=tail[0],iTemp2=tail[1],iAccessRight=tail[2]))
    c.done(); return groups,users

def _ver_tuple(ver):
    import re
    m = re.search(r'(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?', ver or '')
    if not m:
        return (0, 0, 0, 0)
    return tuple(int(x or 0) for x in m.groups())

def parse_version(b):
    c=Cur(b); s=c.text(); c.done()
    # Rebuild dùng schema McgsPro 3.3.6.6354 SP1.3 (MCGSEXPIRY 100B,
    # typeinfo_336.bin); nếu backup gốc từ bản mới hơn (kể cả
    # 3.3.6.12192 SP2 hay 3.5.x) thì chuẩn hóa MCGSVER về
    # 'McgsPro 3.3.6.6354 SP1.3' để mở sạch không báo 工程已损坏 trên
    # cả McgsPro 3.3.6 lẫn 3.5.2.
    out_ver = s
    if _ver_tuple(s) > (3, 3, 6, 6354):
        out_ver = 'McgsPro 3.3.6.6354 SP1.3'
        print(f"CẢNH BÁO: backup gốc tạo bằng '{s}' (cao hơn 3.3.6.6354) — "
              f"đã chuẩn hóa MCGSVER về '{out_ver}' để tương thích cả 3.3.6 và 3.5.2.")
    return s,(out_ver+'\0').encode('utf-16le')

def parse_identify(b):
    c=Cur(b); a=c.text(); flag=c.take(1)[0]; d=c.text(); e=c.text(); c.done()
    return dict(field1=a,flag=flag,field2=d,field3=e)

def parse_current_language(objects_dir):
    import configparser
    ini = Path(objects_dir) / 'lan_setup.ini'
    if not ini.is_file():
        return 0
    try:
        cp = configparser.ConfigParser()
        cp.read(ini, encoding='utf-8')
        return int(cp.get('current_language', 'type', fallback='0').strip())
    except Exception:
        return 0


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('objects',help='runtime objects directory')
    ap.add_argument('out',help='output directory')
    ap.add_argument('--linguist-template',help='optional linguist_336.bin for non-compiled languages')
    ap.add_argument('--keep-password-hash',action='store_true',
                    help='pass runtime 32-hex password digest into strPassword '
                         '(opt-in, unproven editor semantics; output is sensitive)')
    a=ap.parse_args(); src=Path(a.objects); out=Path(a.out); out.mkdir(parents=True,exist_ok=True)
    def find(suffix):
        hits=sorted(src.glob('*'+suffix))
        if len(hits)!=1: raise SystemExit(f'expected one *{suffix}, got {hits}')
        return hits[0].read_bytes()
    def find_opt(suffix):
        hits=sorted(src.glob('*'+suffix))
        return hits[0].read_bytes() if hits else None
    b0=find_opt('language_0.bin')
    b1=find_opt('language_1.bin')
    l0=parse_runtime_language(b0) if b0 is not None else []
    l1=parse_runtime_language(b1) if b1 is not None else list(l0)
    extra_langs={}
    for p in sorted(src.glob('*language_*.bin')):
        if '.raw.' in p.name or p.name.endswith('language_font.bin'):
            continue
        m=re.search(r'language_(\d+)\.bin$',p.name)
        if m:
            lid=int(m.group(1))
            if lid>=2:
                extra_langs[lid]=parse_runtime_language(p.read_bytes())
    tmpl=Path(a.linguist_template).read_bytes() if a.linguist_template else None
    current_lang=parse_current_language(src)
    lan_setup=parse_lan_setup(src)
    (out/'MCGSLINGUIST.bin').write_bytes(build_linguist(l0,l1,tmpl,current_lang=current_lang,extra_langs=extra_langs or None,lan_setup=lan_setup))
    groups,users=parse_groupuser(find('MCGS_GROUPUSER.bin'),
                                 keep_password_hash=a.keep_password_hash)
    (out/'SecurityGroup.json').write_text(json.dumps(groups,ensure_ascii=False,indent=2),encoding='utf-8')
    (out/'SecurityUser.json').write_text(json.dumps(users,ensure_ascii=False,indent=2),encoding='utf-8')
    bf=find_opt('language_font.bin')
    (out/'language_font.json').write_text(json.dumps(parse_font(bf) if bf else {},ensure_ascii=False,indent=2),encoding='utf-8')
    ver,blob=parse_version(find('MCGS_VERSION.bin'))
    (out/'MCGSVER.bin').write_bytes(blob)
    bexp=find_opt('MCGS_EXPIRY.bin')
    bid=find_opt('MCGS_PROJECTIDENTIFY.bin')
    meta=dict(version=ver,current_language=current_lang,
              expiry_runtime=bexp.hex() if bexp else '',
              project_identify=parse_identify(bid) if bid else {},
              language_entries=len(l0),languages=2+len(extra_langs),groups=len(groups),users=len(users))
    (out/'meta.json').write_text(json.dumps(meta,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps(meta,ensure_ascii=False))

if __name__=='__main__': main()
