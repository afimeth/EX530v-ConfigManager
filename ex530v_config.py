#!/usr/bin/env python3
"""EX530v configuration inspection and OFFLINE candidate patching.
Never uploads, flashes, authenticates or writes to router.
Vendor's DslCpeConfig is XML-like and has unquoted 'val' fields.
"""
import argparse, difflib, hashlib, json, re, sys
from pathlib import Path
OPEN=re.compile(r'<([A-Za-z_][\w-]*)(?=\s|/?>)([^<>]*)>')
VALU=re.compile(r'(?<![\w])val=(?:"([^"]*)"|\'([^\']*)\'|([^\s/>]+))')
INSTANCE=re.compile(r'instance=(?:"([^"]+)"|([^\s/>]+))')
FORBIDDEN=('Password','Pwd','Passphrase','Secret','Key','Token','Credential','Private')
PROTECTED=('Device.ManagementServer','Device.UserInterface.RemoteAccess','Device.DeviceInfo',
           'Device.X_TP_UserCfg','Device.X_TP_AppCfg.HttpCfg',
           'Device.PPP','Device.Ethernet','Device.Routing')
def digest(b): return hashlib.sha256(b).hexdigest()
def parse_lines(data):
    stack=[]; found=[]; nodes=[]
    for idx,line in enumerate(data.splitlines(keepends=True)):
        s=line.strip()
        # vendor configs put opening and closing tags on separate lines
        if s.startswith('</'):
            name=s[2:].split('>',1)[0].strip()
            if stack and stack[-1].split('[',1)[0]==name:stack.pop()
            continue
        m=OPEN.search(s)
        if not m or s.startswith('<?'):continue
        tag,attrs=m.groups()
        inst=INSTANCE.search(attrs)
        leaf=tag+('['+(inst.group(1) or inst.group(2))+']' if inst else '')
        path='.'.join(stack+[leaf])
        v=VALU.search(attrs)
        if v:found.append((idx,path,m,v))
        if not s.endswith('/>') and not s.startswith('<!'):
            stack.append(leaf)
    return found
def safe_path(path):
    if not path.startswith('DslCpeConfig.Device.'):return False
    if any(x.casefold() in path.casefold() for x in FORBIDDEN):return False
    if any(path.startswith('DslCpeConfig.'+x) for x in PROTECTED):return False
    return True
def main():
    p=argparse.ArgumentParser()
    p.add_argument('config',type=Path)
    sub=p.add_subparsers(dest='cmd',required=True)
    sub.add_parser('inventory')
    a=sub.add_parser('candidate');a.add_argument('--policy',type=Path,required=True);a.add_argument('--out',type=Path,required=True)
    args=p.parse_args()
    raw=args.config.read_bytes();text=raw.decode('utf-8')
    if '<DslCpeConfig>' not in text or '</DslCpeConfig>' not in text:
        raise SystemExit('DENIED: unrecognized configuration format')
    entries=parse_lines(text)
    if args.cmd=='inventory':
        counts={}
        for _,path,_,_ in entries:
            section=path.split('.')[2] if len(path.split('.'))>2 else '?'
            counts[section]=counts.get(section,0)+1
        print(json.dumps({'sha256':digest(raw),'bytes':len(raw),'valued_fields':len(entries),'sections':counts},indent=2))
        return
    policy=json.loads(args.policy.read_text())
    if policy.get('model')!='EX530v(EU)' or not isinstance(policy.get('changes'),list):
        raise SystemExit('DENIED: explicit EX530v(EU) policy required')
    lines=text.splitlines(keepends=True)
    applied=[]
    for change in policy['changes']:
        path=change['path']; expected=change['expect']; target=change['value']
        if not safe_path(path):raise SystemExit('DENIED: protected/secret path '+path)
        if not all(isinstance(x,str) and x and len(x)<=128 for x in (path,expected,target)):
            raise SystemExit('DENIED: invalid value')
        if any(c in target for c in ('<','>','&','\n','\r','"',"'",' ')):
            raise SystemExit('DENIED: characters need vendor-format validation')
        candidates=[x for x in entries if x[1]==path]
        if len(candidates)!=1:raise SystemExit('DENIED: path must match exactly one field: '+path+' ('+str(len(candidates))+')')
        idx,_,m,v=candidates[0]
        old=next((a for a in v.groups() if a is not None),'')
        if old!=expected:raise SystemExit('DENIED: expected baseline mismatch: '+path)
        current=lines[idx]
        start=m.start(2)+v.start();end=m.start(2)+v.end()
        # offset m.start(2) is relative to stripped string; locate the full tag
        tagstart=current.index('<'+m.group(1))
        start=tagstart+m.start(2)-m.start()+v.start()
        end=tagstart+m.start(2)-m.start()+v.end()
        oldpart=current[start:end]
        if oldpart != v.group(0): raise SystemExit('DENIED: offset check failed')
        replacement='val='+('"' +target+'"' if v.group(1) is not None else ("'"+target+"'" if v.group(2) is not None else target))
        lines[idx]=current[:start]+replacement+current[end:]
        applied.append({'path':path,'old':old,'new':target})
    result=''.join(lines).encode()
    if args.out.resolve()==args.config.resolve():raise SystemExit('DENIED: candidate must not overwrite original')
    args.out.parent.mkdir(parents=True,exist_ok=True)
    args.out.write_bytes(result);args.out.chmod(0o600)
    print(json.dumps({'input_sha256':digest(raw),'candidate_sha256':digest(result),'changes':applied,
      'note':'LOCAL CANDIDATE ONLY; router restore compatibility NOT VERIFIED'},indent=2))
if __name__=='__main__':main()
