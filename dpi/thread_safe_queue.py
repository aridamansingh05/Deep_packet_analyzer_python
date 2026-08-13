from collections import deque
from threading import Condition
class TSQueue:
 def __init__(self,max_size=10000):self.max_size=max_size;self.q=deque();self.cv=Condition();self.closed=False
 def push(self,item):
  with self.cv:
   while len(self.q)>=self.max_size and not self.closed:self.cv.wait()
   if self.closed:return False
   self.q.append(item);self.cv.notify_all();return True
 def pop(self,timeout=.1):
  with self.cv:
   if not self.q and not self.closed:
    if not self.cv.wait_for(lambda:self.q or self.closed,timeout):return None
   if not self.q:return None
   x=self.q.popleft();self.cv.notify_all();return x
 def close(self):
  with self.cv:self.closed=True;self.cv.notify_all()
 shutdown=close
 def qsize(self):
  with self.cv:return len(self.q)
