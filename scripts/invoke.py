"""Send syslog lines to the endpoint.

Usage:  python scripts/invoke.py [--profile future-unicorn] "line 1" "line 2"
        python scripts/invoke.py --file my_syslog.txt
"""
import argparse, json
import boto3

ap = argparse.ArgumentParser()
ap.add_argument('lines', nargs='*')
ap.add_argument('--file')
ap.add_argument('--profile')
ap.add_argument('--region', default='eu-north-1')
ap.add_argument('--endpoint', default='nxos-syslog')
ap.add_argument('-k', type=int, default=1)
a = ap.parse_args()

lines = list(a.lines)
if a.file:
    lines += [l.strip() for l in open(a.file, encoding='utf-8') if l.strip()]
rt = boto3.Session(profile_name=a.profile, region_name=a.region).client('sagemaker-runtime')
resp = rt.invoke_endpoint(EndpointName=a.endpoint, ContentType='application/json',
                          Body=json.dumps({'lines': lines, 'k': a.k}))
out = json.loads(resp['Body'].read())
print('model version:', out['model_version'])
for r in out['results']:
    best = r['results'][0]
    flag = '  [NEEDS REVIEW]' if r['needs_review'] else ''
    print(f"\n> {r['input']}\n  {best['code']} (sev {best['severity']}, {r['method']}, conf {r['confidence']}){flag}")
    print(f"  Why:  {best['explanation']}\n  Do:   {best['action']}")
