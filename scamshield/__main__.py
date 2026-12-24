import sys,json
from .core import analyze,render
def main():
    text=" ".join(sys.argv[1:]) or sys.stdin.read()
    r=analyze(text)
    print(json.dumps(r,ensure_ascii=False,indent=2) if "--json" in sys.argv else render(r))
if __name__=="__main__": main()
