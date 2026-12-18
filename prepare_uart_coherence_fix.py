"""Prepare a source-level UART fix and tests using actual v5.2 functions."""
from pathlib import Path
import re,difflib,json,hashlib
R=Path(__file__).resolve().parent;S=R/'reports/v17-serial-rootcause-20261012';W=R/'uart-coherence-fix-v1';W.mkdir(exist_ok=True)
original=(S/'serial-v5.2.c').read_text();fixed=original
helper='''static void
serial_sync_fifo_receive(serial_t *dev)
{
    if (!dev->fifo_enabled)
        return;

    const int empty = fifo_get_empty(dev->rcvr_fifo);
    dev->lsr = (dev->lsr & ~0x01) | (empty ? 0 : 0x01);
    dev->int_status = (dev->int_status & ~SERIAL_INT_RECEIVE) |
                      ((!empty && fifo_get_ready(dev->rcvr_fifo)) ? SERIAL_INT_RECEIVE : 0);
    if (empty)
        serial_clear_timeout(dev);
    else
        serial_update_ints(dev);
}

'''
assert fixed.count('static void\nserial_receive_timer')==1
fixed=fixed.replace('static void\nserial_receive_timer',helper+'static void\nserial_receive_timer')
old='''    serial_log("serial_timeout_timer()\\n");

    dev->lsr |= 0x01;'''
new='''    serial_log("serial_timeout_timer()\\n");

    /* A delayed callback must not invent a byte after reset/mode change. */
    if (!dev->fifo_enabled) {
        serial_clear_timeout(dev);
        return;
    }
    if (fifo_get_empty(dev->rcvr_fifo)) {
        serial_sync_fifo_receive(dev);
        return;
    }

    dev->lsr |= 0x01;'''
assert fixed.count(old)==1;fixed=fixed.replace(old,new)
old='''serial_reset_fifo(serial_t *dev)
{
    fifo_reset_evt''';new='''serial_reset_fifo(serial_t *dev)
{
    serial_clear_timeout(dev);
    fifo_reset_evt'''
assert fixed.count(old)==1;fixed=fixed.replace(old,new)
old='''                    fifo_reset(dev->rcvr_fifo);
                    break;''';new='''                    fifo_reset(dev->rcvr_fifo);
                    dev->lsr &= ~0x01;
                    dev->int_status &= ~SERIAL_INT_RECEIVE;
                    serial_clear_timeout(dev);
                    break;'''
assert fixed.count(old)==1;fixed=fixed.replace(old,new)
old='''                    else
                        fifo_reset(dev->rcvr_fifo);
                }
                if (val & 0x04)''';new='''                    else
                        fifo_reset(dev->rcvr_fifo);
                    serial_clear_timeout(dev);
                }
                if (val & 0x04)'''
assert fixed.count(old)==1;fixed=fixed.replace(old,new)
old='''                fifo_reset(dev->xmit_fifo);
                fifo_reset(dev->rcvr_fifo);
            }
            break;''';new='''                fifo_reset(dev->xmit_fifo);
                fifo_reset(dev->rcvr_fifo);
                serial_sync_fifo_receive(dev);
            }
            break;'''
assert fixed.count(old)==1;fixed=fixed.replace(old,new)
old='''                ret = fifo_read_evt(dev->rcvr_fifo);

                if (dev->lsr & 0x01)''';new='''                ret = fifo_read_evt(dev->rcvr_fifo);
                serial_sync_fifo_receive(dev);

                if (dev->lsr & 0x01)'''
assert fixed.count(old)==1;fixed=fixed.replace(old,new)
old='''        case 5:
            ret = dev->lsr;''';new='''        case 5:
            serial_sync_fifo_receive(dev);
            ret = dev->lsr;'''
assert fixed.count(old)==1;fixed=fixed.replace(old,new)
fifo_original=(S/'fifo-v5.2.c').read_text()
old='ret = abs(fifo->end - fifo->start);';new='ret = (fifo->end - fifo->start + fifo->len) % fifo->len;'
assert fifo_original.count(old)==1;fifo_fixed=fifo_original.replace(old,new)
for path,content in [('serial.original.c',original),('serial.fixed.c',fixed),('fifo.original.c',fifo_original),('fifo.fixed.c',fifo_fixed)]:
 (W/path).write_text(content,newline='\n')
patch=''.join(difflib.unified_diff(original.splitlines(True),fixed.splitlines(True),fromfile='a/src/device/serial.c',tofile='b/src/device/serial.c'))+''.join(difflib.unified_diff(fifo_original.splitlines(True),fifo_fixed.splitlines(True),fromfile='a/src/utils/fifo.c',tofile='b/src/utils/fifo.c'))
(W/'86box-v5.2-uart-coherence.patch').write_text(patch,newline='\n')
headers=(S/'serial-v5.2.h').read_text();headers=headers[headers.index('#define SERIAL_8250'):headers.index('extern serial_port_t')]
fifo_header=(S/'fifo-v5.2.h').read_text()
prefix='''#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#define SERIAL_MAX 8
#define ISA_CYCLES(n) (n)
#define serial_log(...) ((void)0)
#define fifo_log(...) ((void)0)
#define fatal(...) do { fprintf(stderr,__VA_ARGS__); abort(); } while(0)
typedef struct { int enabled; double delay; unsigned schedules; } pc_timer_t;
static long cycles;
static void timer_disable(pc_timer_t *t) { t->enabled=0; }
static void timer_on_auto(pc_timer_t *t,double d) { t->enabled=1;t->delay=d;t->schedules++; }
static void picint_common(int mask,int level,int set,uint8_t *state) { (void)mask;(void)level;*state=!!set; }
'''+headers+'\n'+fifo_header+'''
static void serial_transmit_period(serial_t *dev) { (void)dev; }
static void serial_update_speed(serial_t *dev) { (void)dev; }
static void serial_rcvr_d_empty_evt(void *priv);
static void serial_rcvr_d_overrun_evt(void *priv);
static void serial_rcvr_d_ready_evt(void *priv);
static void serial_xmit_d_empty_evt(void *priv);
'''
functions=['serial_do_irq','serial_update_ints','serial_clear_timeout','serial_receive_timer','serial_timeout_timer','serial_reset_fifo','serial_write','serial_read','serial_rcvr_d_empty_evt','serial_rcvr_d_overrun_evt','serial_rcvr_d_ready_evt','serial_xmit_d_empty_evt']
def extract(text,name):
 m=re.search(r'(?ms)^(?:static )?(?:void|uint8_t)\n'+name+r'\([^\n]*\)\n\{.*?^\}',text);assert m,name
 return m[0]+'\n\n'
enum=re.search(r'(?ms)^enum \{.*?^\};',original)[0]
tests=r'''
static serial_t *init(unsigned trigger,int fifo_on) {
 serial_t *d=calloc(1,sizeof(*d));assert(d);d->type=SERIAL_16550;d->irq=4;d->ier=1;d->mctrl=8;d->lsr=0x60;d->lcr=3;d->bits=10;d->transmit_period=100;d->out_new=0xffff;d->dlab=96;
 d->rcvr_fifo=fifo16_init();d->xmit_fifo=fifo16_init();
 fifo_set_priv(d->rcvr_fifo,d);fifo_set_priv(d->xmit_fifo,d);
 fifo_set_d_empty_evt(d->rcvr_fifo,serial_rcvr_d_empty_evt);fifo_set_d_overrun_evt(d->rcvr_fifo,serial_rcvr_d_overrun_evt);fifo_set_d_ready_evt(d->rcvr_fifo,serial_rcvr_d_ready_evt);fifo_set_d_empty_evt(d->xmit_fifo,serial_xmit_d_empty_evt);
 fifo_reset_evt(d->rcvr_fifo);fifo_reset_evt(d->xmit_fifo);fifo_set_trigger_len(d->rcvr_fifo,trigger);fifo_set_trigger_len(d->xmit_fifo,16);d->fifo_enabled=fifo_on;d->fcr=fifo_on;return d;
}
static void done(serial_t *d) { fifo_close(d->rcvr_fifo);fifo_close(d->xmit_fifo);free(d); }
static void receive(serial_t *d,uint8_t byte) { d->out_new=byte;serial_receive_timer(d); }
static void fire(serial_t *d) { if(d->timeout_timer.enabled) { d->timeout_timer.enabled=0;serial_timeout_timer(d); } }
static unsigned drain(serial_t *d,unsigned limit) { unsigned n=0;while((serial_read(0x3fd,d)&1)&&n<limit) { serial_read(0x3f8,d);n++; }return n; }
int main(void) {
 unsigned cases=0;serial_t *d=init(1,1);receive(d,0x4d);assert(d->timeout_timer.enabled);serial_write(0x3fa,3,d);fire(d);unsigned reads=drain(d,64);
#ifndef PATCHED
 assert(reads==64 && fifo_get_empty(d->rcvr_fifo));done(d);d=init(1,1);((fifo_t*)d->rcvr_fifo)->start=15;((fifo_t*)d->rcvr_fifo)->end=1;assert(fifo_get_count(d->rcvr_fifo)==14);done(d);
 puts("{\"baseline_livelock_after_receive_reset\":true,\"bounded_reads\":64,\"wrapped_fifo_count_wrong\":true,\"synthetic_but_register_sequence_real\":true}");return 0;
#else
 assert(reads==0 && !(d->lsr&1) && !d->timeout_timer.enabled && !(d->int_status&6) && !d->irq_state);done(d);cases++;
 // Exhaustive circular-buffer occupancy, including full/empty equality.
 for(unsigned len=16;len<=64;len+=48) for(unsigned start=0;start<len;start++) for(unsigned end=0;end<len;end++) {
  fifo_t *f=fifo_init(len);f->start=start;f->end=end;f->full=0;assert(fifo_get_count(f)==(int)((end+len-start)%len));cases++;
  if(start==end) { f->full=1;assert(fifo_get_count(f)==(int)len);cases++; }fifo_close(f);
 }
 // Packets of every size, all trigger levels, and circular wraparound.
 unsigned triggers[]={1,4,8,14};
 for(unsigned t=0;t<4;t++) for(unsigned n=1;n<=16;n++) {
  d=init(triggers[t],1);
  for(unsigned round=0;round<40;round++) {
   for(unsigned i=0;i<n;i++)receive(d,(uint8_t)(round*19+i));
   assert(fifo_get_count(d->rcvr_fifo)==(int)n);assert(!!(d->int_status&4)==(n>=triggers[t]));
   fire(d);assert((d->lsr&1)&&(d->int_status&2));
   for(unsigned i=0;i<n;i++) { assert(serial_read(0x3fd,d)&1);assert(serial_read(0x3f8,d)==(uint8_t)(round*19+i));cases++; }
   assert(!(serial_read(0x3fd,d)&1)&&fifo_get_empty(d->rcvr_fifo)&&!d->timeout_timer.enabled&&!(d->int_status&6)&&!d->irq_state);cases++;
  }done(d);
 }
 // No byte may be fabricated by an obsolete timeout, including non-FIFO.
 for(unsigned on=0;on<=1;on++) {
  d=init(1,on);serial_timeout_timer(d);assert(!(d->lsr&1)&&!(d->int_status&2));done(d);cases++;
  d=init(1,on);receive(d,0x81);serial_timeout_timer(d);assert(serial_read(0x3f8,d)==0x81);assert(!(d->lsr&1));done(d);cases++;
 }
 // Stale host status recovers on LSR read, and independently on RBR read.
 for(unsigned port=0;port<2;port++) { d=init(1,1);d->lsr|=1;d->int_status|=6;d->timeout_timer.enabled=1;serial_update_ints(d);assert(d->irq_state);serial_read(port?0x3f8:0x3fd,d);assert(!(d->lsr&1)&&!(d->int_status&6)&&!d->timeout_timer.enabled&&!d->irq_state);done(d);cases++; }
 d=init(1,1);((fifo_t*)d->rcvr_fifo)->ready=1;d->lsr|=1;d->int_status|=6;serial_read(0x3fd,d);assert(!(d->lsr&1)&&!(d->int_status&6)&&!d->irq_state);done(d);cases++;
 // DLAB reads preserve pending data and return the divisor.
 d=init(1,1);receive(d,0x7b);d->lcr|=0x80;assert(serial_read(0x3f8,d)==96&&fifo_get_count(d->rcvr_fifo)==1&&(d->lsr&1));d->lcr&=~0x80;assert(serial_read(0x3f8,d)==0x7b);done(d);cases++;
 // FIFO disable and reset cancel RX timeout; TX-only reset preserves RX.
 d=init(1,1);receive(d,0xa2);serial_write(0x3fa,0,d);assert(!d->fifo_enabled&&!d->timeout_timer.enabled&&!(d->lsr&1));done(d);cases++;
 d=init(1,1);receive(d,0xa3);serial_write(0x3fa,5,d);assert(fifo_get_count(d->rcvr_fifo)==1&&d->timeout_timer.enabled);assert(serial_read(0x3f8,d)==0xa3);done(d);cases++;
 // Already-loopback MCR writes reset FIFO without leaving stale Data Ready.
 d=init(1,1);d->mctrl=0x18;receive(d,0x4d);serial_write(0x3fc,0x19,d);assert(fifo_get_empty(d->rcvr_fifo)&&!(d->lsr&1)&&!d->timeout_timer.enabled);done(d);cases++;
 // Receiver overrun and other line errors survive RX-status synchronization.
 d=init(1,1);for(unsigned i=0;i<17;i++)receive(d,(uint8_t)i);assert(d->lsr&2);d->lsr|=0x1e;unsigned lsr=serial_read(0x3fd,d);assert((lsr&0x1f)==0x1f);for(unsigned i=0;i<16;i++)assert(serial_read(0x3f8,d)==i);assert(!(d->lsr&1));done(d);cases++;
 // Repeat the formerly pathological reset sequence, then receive valid data.
 d=init(1,1);for(unsigned i=0;i<1000;i++) { receive(d,0x4d);serial_write(0x3fa,3,d);fire(d);assert(drain(d,64)==0);receive(d,(uint8_t)i);assert(serial_read(0x3f8,d)==(uint8_t)i);cases++; }done(d);
 printf("{\"status\":\"PASS\",\"cases\":%u,\"original_functions_compiled\":true,\"timers_and_pic_are_test_doubles\":true,\"guest_tested\":false}\n",cases);return 0;
#endif
}
'''
for label,s,f in [('original',original,fifo_original),('fixed',fixed,fifo_fixed)]:
 fifo_body=f[f.index('int\nfifo_get_count'):f.index('#ifdef FIFO_STANDALONE\nenum')]
 extracted=''
 for name in functions:
  extracted+=extract(s,name)
  if name=='serial_clear_timeout' and label=='fixed':extracted+=helper
 (W/f'test-{label}.c').write_text(prefix+'\n'+fifo_body+'\n'+enum+'\n'+extracted+tests,newline='\n')
report=dict(original_serial_sha256=hashlib.sha256((S/'serial-v5.2.c').read_bytes()).hexdigest(),original_fifo_sha256=hashlib.sha256((S/'fifo-v5.2.c').read_bytes()).hexdigest(),patch=str(W/'86box-v5.2-uart-coherence.patch'),emulator_binary_modified=False,guest_driver_modified=False,applied_to_iso=False)
(W/'preparation.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))
