from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent/'vendor'))
from w2k386.gui import start
start(Path(__file__).resolve().parent)
