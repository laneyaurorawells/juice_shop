import csv, argparse, re
from pathlib import Path
from collections import defaultdict, Counter
from urllib.parse import urlsplit, parse_qsl

def main():
    parser=argparse.ArgumentParser(description='Merge ZAP exports into an endpoint inventory')
    parser.add_argument('--directory', default='.')
    parser.add_argument('--prefix', default='localhost_3000')
    parser.add_argument('--origin', default='http://localhost:3000')
    args=parser.parse_args()
    folder=Path(args.directory); origin=urlsplit(args.origin)
    data=defaultdict(lambda: {'sources':set(),'codes':set(),'params':set(),'count':0,'flags':set()})
    counts=Counter()
    def add(url,method,source,code='',flag=''):
        try: u=urlsplit(url.strip())
        except ValueError: counts['invalid']+=1; return
        if (u.scheme,u.netloc)!=(origin.scheme,origin.netloc): counts['out_of_scope']+=1; return
        path=u.path or '/'
        parts=path.strip('/').split('/')
        if parts[0] in ('assets','public') and len(parts)>2 and sum(x in ('assets','public') for x in parts[:-1])>=3:
            counts['suspected_recursive_path']+=1; return
        if path.startswith('/socket.io'): category='Socket.IO'
        elif path.startswith(('/api/','/rest/')): category='API'
        elif re.search(r'\.js(?:\.map)?$',path,re.I): category='JavaScript'
        elif path.startswith(('/assets/','/public/')) or re.search(r'\.(css|png|jpg|jpeg|svg|gif|ico|woff2?|ttf|webp)$',path,re.I): category='Static resource'
        else: category='Other / review'
        key=(category,path,method or 'UNKNOWN')
        d=data[key]; d['sources'].add(source); d['count']+=1
        if code: d['codes'].add(code)
        if flag: d['flags'].add(flag)
        d['params'].update(k for k,v in parse_qsl(u.query,keep_blank_values=True))
    with (folder/f'{args.prefix}_site_tree.txt').open(encoding='utf-8-sig') as f:
        for line in f:
            if line.strip(): add(line,'','Sites Tree')
    for suffix,source in [('spider','Spider'),('ajax_spider','AJAX Spider'),('history','History')]:
        with (folder/f'{args.prefix}_{suffix}.csv').open(encoding='utf-8-sig',newline='') as f:
            for r in csv.DictReader(f): add(r.get('URL') or r.get('URI') or '',r.get('Method',''),source,r.get('Code',''),r.get('Flags',''))
    # Attach URL-only evidence to known methods without inventing methods.
    known=defaultdict(list)
    for k in data:
        if k[2]!='UNKNOWN': known[k[:2]].append(k)
    for k in list(data):
        if k[2]=='UNKNOWN' and k[:2] in known:
            for target in known[k[:2]]:
                data[target]['sources'].update(data[k]['sources']); data[target]['params'].update(data[k]['params'])
            del data[k]
    fields=['Category','Method','Path','Query Parameter Names','Sources','Observed Status Codes','Spider Flags','Record Count (method-specific)','Auth Required','Body Parameters','Validation']
    with (folder/'endpoint_inventory.csv').open('w',encoding='utf-8',newline='') as f:
        w=csv.writer(f); w.writerow(fields)
        for (cat,path,method),d in sorted(data.items()):
            w.writerow([cat,method,path,', '.join(sorted(d['params'])),', '.join(sorted(d['sources'])),', '.join(sorted(d['codes'])),', '.join(sorted(d['flags'])),d['count'],'Unknown','Not exported','Pending'])
    print('Excluded records:',dict(counts)); print('Inventory rows:',len(data)); print('Categories:',dict(Counter(k[0] for k in data)))
if __name__=='__main__': main()
