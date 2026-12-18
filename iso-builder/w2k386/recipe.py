"""Apply a hash-bound component recipe to a user-supplied original file."""
from pathlib import Path
import argparse,hashlib,json
def sha(data):return hashlib.sha256(data).hexdigest()
def apply(original,recipe):
 if recipe.get('schema')!=1:raise ValueError('Unsupported recipe schema')
 if len(original)!=recipe['input_bytes'] or sha(original)!=recipe['input_sha256']:raise ValueError('Original file size or SHA-256 does not match this recipe')
 output=bytearray()
 for op in recipe['operations']:
  if set(op)=={'copy'}:
   at,size=op['copy']
   if not isinstance(at,int) or not isinstance(size,int) or at<0 or size<=0 or at+size>len(original):raise ValueError('Invalid copy range')
   output.extend(original[at:at+size])
  elif set(op)=={'data'}:output.extend(bytes.fromhex(op['data']))
  else:raise ValueError('Invalid recipe operation')
  if len(output)>recipe['output_bytes']:raise ValueError('Output exceeds declared size')
 if len(output)!=recipe['output_bytes'] or sha(output)!=recipe['output_sha256']:raise ValueError('Reconstructed output failed integrity check')
 return bytes(output)
def main():
 a=argparse.ArgumentParser(description=__doc__);a.add_argument('recipe',type=Path);a.add_argument('original',type=Path);a.add_argument('--output',type=Path);args=a.parse_args()
 r=json.loads(args.recipe.read_text(encoding='utf-8'));result=apply(args.original.read_bytes(),r)
 if args.output:
  if args.output.resolve()==args.original.resolve():raise ValueError('Choose a separate output file')
  args.output.parent.mkdir(parents=True,exist_ok=True)
  with args.output.open('xb') as f:f.write(result)
  if sha(args.output.read_bytes())!=r['output_sha256']:raise ValueError('Written output failed integrity check')
  print('Verified output',str(args.output),sha(result))
 else:print('Verified reconstruction in memory',r['id'],sha(result),'Use --output with a new file path to write it.')
if __name__=='__main__':main()
