#include <stdint.h>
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
#define SERIAL_8250          0
#define SERIAL_8250_PCJR_3F8 1
#define SERIAL_8250_PCJR_2F8 2
#define SERIAL_16450         3
#define SERIAL_16550         4
#define SERIAL_16650         5
#define SERIAL_16750         6
#define SERIAL_16850         7
#define SERIAL_16950         8

#define SERIAL_FIFO_SIZE 16

/* Default settings for the standard ports. */
#define COM1_ADDR 0x03f8
#define COM1_IRQ  4
#define COM2_ADDR 0x02f8
#define COM2_IRQ  3
#define COM3_ADDR 0x03e8
#define COM3_IRQ  4
#define COM4_ADDR 0x02e8
#define COM4_IRQ  3
// The following support being assingned IRQ 3, 4, 5, 9, 10, 11, 12 or 15
// There doesn't appear to be any specific standard however
// So defaults have been chosen arbitarily
// TODO: Allow configuration of the IRQ in the UI
//#define COM5_ADDR 0x03f0
//#define COM5_IRQ  3
#define COM5_ADDR 0x02f0
#define COM5_IRQ  11
#define COM6_ADDR 0x03e0
#define COM6_IRQ  10
#define COM7_ADDR 0x02e0
#define COM7_IRQ  9

struct serial_device_s;
struct serial_s;

typedef struct serial_s {
    uint8_t lsr;
    uint8_t thr;
    uint8_t mctrl;
    uint8_t rcr;
    uint8_t iir;
    uint8_t ier;
    uint8_t lcr;
    uint8_t msr;
    uint8_t dat;
    uint8_t int_status;
    uint8_t scratch;
    uint8_t fcr;
    uint8_t irq;
    uint8_t type;
    uint8_t inst;
    uint8_t transmit_enabled;
    uint8_t fifo_enabled;
    uint8_t bits;
    uint8_t data_bits;
    uint8_t baud_cycles;
    uint8_t txsr;
    uint8_t txsr_empty;
    uint8_t msr_set;
    uint8_t irq_state;

    uint16_t dlab;
    uint16_t base_address;
    uint16_t out_new;
    uint16_t thr_empty;

    void *rcvr_fifo;
    void *xmit_fifo;

    pc_timer_t transmit_timer;
    pc_timer_t timeout_timer;
    pc_timer_t receive_timer;
    double     clock_src;
    double     transmit_period;

    struct serial_device_s *sd;
} serial_t;

typedef struct serial_device_s {
    void    (*rcr_callback)(struct serial_s *serial, void *priv);
    void    (*dtr_callback)(struct serial_s *serial, int status, void *priv);
    void    (*dev_write)(struct serial_s *serial, void *priv, uint8_t data);
    void    (*lcr_callback)(struct serial_s *serial, void *priv, uint8_t lcr);
    void    (*transmit_period_callback)(struct serial_s *serial, void *priv, double transmit_period);
    void     *priv;
    serial_t *serial;
} serial_device_t;

typedef struct serial_port_s {
    uint8_t enabled;
} serial_port_t;


/*
 * 86Box    A hypervisor and IBM PC system emulator that specializes in
 *          running old operating systems and software designed for IBM
 *          PC systems and compatibles from 1981 through fairly recent
 *          system designs based on the PCI bus.
 *
 *          This file is part of the 86Box distribution.
 *
 *          FIFO infrastructure header.
 *
 * Authors: Miran Grca, <mgrca8@gmail.com>
 *
 *          Copyright 2023-2025 Miran Grca.
 */
#ifndef FIFO_H
#define FIFO_H

#define FIFO(size)                      \
    typedef struct {                    \
        int     start;                  \
        int     end;                    \
        int     trigger_len;            \
        int     len;                    \
        int     empty;                  \
        int     overrun;                \
        int     full;                   \
        int     ready;                  \
        int     d_empty;                \
        int     d_overrun;              \
        int     d_full;                 \
        int     d_ready;                \
                                        \
        void   *priv;                   \
                                        \
        void  (*d_empty_evt)(void *);   \
        void  (*d_overrun_evt)(void *); \
        void  (*d_full_evt)(void *);    \
        void  (*d_ready_evt)(void *);   \
                                        \
        uint8_t tag[64];                \
        uint8_t buf[size];              \
    } fifo## size ##_t;

FIFO()

FIFO(16)
#define fifo16_init() fifo_init(16)

FIFO(64)
#define fifo64_init() fifo_init(64)

extern int        fifo_get_count(void *priv);
extern void       fifo_write(uint8_t val, void *priv);
extern void       fifo_write_tagged(uint8_t tag, uint8_t val, void *priv);
extern void       fifo_write_evt(uint8_t val, void *priv);
extern void       fifo_write_evt_tagged(uint8_t tag, uint8_t val, void *priv);
extern uint8_t    fifo_read(void *priv);
extern uint8_t    fifo_read_tagged(uint8_t *tag, void *priv);
extern uint8_t    fifo_read_evt(void *priv);
extern uint8_t    fifo_read_evt_tagged(uint8_t *tag, void *priv);
extern void       fifo_clear_overrun(void *priv);
extern int        fifo_get_full(void *priv);
extern int        fifo_get_d_full(void *priv);
extern int        fifo_get_empty(void *priv);
extern int        fifo_get_d_empty(void *priv);
extern int        fifo_get_overrun(void *priv);
extern int        fifo_get_d_overrun(void *priv);
extern int        fifo_get_ready(void *priv);
extern int        fifo_get_d_ready(void *priv);
extern int        fifo_get_trigger_len(void *priv);
extern void       fifo_set_trigger_len(void *priv, int trigger_len);
extern void       fifo_set_len(void *priv, int len);
extern void       fifo_set_d_full_evt(void *priv, void (*d_full_evt)(void *));
extern void       fifo_set_d_empty_evt(void *priv, void (*d_empty_evt)(void *));
extern void       fifo_set_d_overrun_evt(void *priv, void (*d_overrun_evt)(void *));
extern void       fifo_set_d_ready_evt(void *priv, void (*d_ready_evt)(void *));
extern void       fifo_set_priv(void *priv, void *sub_priv);
extern void       fifo_reset(void *priv);
extern void       fifo_reset_evt(void *priv);
extern void       fifo_close(void *priv);
extern void      *fifo_init(int len);

#endif /*FIFO_H*/

static void serial_transmit_period(serial_t *dev) { (void)dev; }
static void serial_update_speed(serial_t *dev) { (void)dev; }
static void serial_rcvr_d_empty_evt(void *priv);
static void serial_rcvr_d_overrun_evt(void *priv);
static void serial_rcvr_d_ready_evt(void *priv);
static void serial_xmit_d_empty_evt(void *priv);

int
fifo_get_count(void *priv)
{
    const fifo_t *fifo = (fifo_t *) priv;
    int           ret  = fifo->len;

    if (fifo->end == fifo->start)
        ret = fifo->full ? fifo->len : 0;
    else
        ret = (fifo->end - fifo->start + fifo->len) % fifo->len;

    return ret;
}

void
fifo_write(uint8_t val, void *priv)
{
    fifo_t *fifo = (fifo_t *) priv;

    fifo->d_full  = fifo->d_empty = 0;
    fifo->d_ready = fifo->d_overrun = 0;

    if (fifo->full)
        fifo->overrun = 1;
    else {
        fifo->buf[fifo->end] = val;
        fifo->end            = (fifo->end + 1) % fifo->len;

        if (fifo->end == fifo->start)
            fifo->full = 1;

        fifo->empty = 0;

        if (fifo_get_count(fifo) >= fifo->trigger_len)
            fifo->ready = 1;
    }
}

void
fifo_write_tagged(uint8_t tag, uint8_t val, void *priv)
{
    fifo_t *fifo = (fifo_t *) priv;

    fifo->d_full  = fifo->d_empty = 0;
    fifo->d_ready = fifo->d_overrun = 0;

    if (fifo->full)
        fifo->overrun = 1;
    else {
        fifo->buf[fifo->end] = val;
        fifo->tag[fifo->end] = tag;
        fifo->end            = (fifo->end + 1) % fifo->len;

        if (fifo->end == fifo->start)
            fifo->full = 1;

        fifo->empty = 0;

        if (fifo_get_count(fifo) >= fifo->trigger_len)
            fifo->ready = 1;
    }
}

void
fifo_write_evt(uint8_t val, void *priv)
{
    fifo_t *fifo = (fifo_t *) priv;

    fifo->d_full  = fifo->d_empty = 0;
    fifo->d_ready = fifo->d_overrun = 0;

    if (fifo->full) {
        fifo->d_overrun = (fifo->overrun != 1);
        fifo->overrun   = 1;
        if (fifo->d_overrun && (fifo->d_overrun_evt != NULL))
            fifo->d_overrun_evt(fifo->priv);
    } else {
        fifo->buf[fifo->end] = val;
        fifo->end            = (fifo->end + 1) % fifo->len;

        if (fifo->end == fifo->start) {
            fifo->d_full = (fifo->full != 1);
            fifo->full   = 1;
            if (fifo->d_full && (fifo->d_full_evt != NULL))
                fifo->d_full_evt(fifo->priv);
        }

        fifo->d_empty = (fifo->empty != 0);
        fifo->empty = 0;
        if (fifo->d_empty && (fifo->d_empty_evt != NULL))
            fifo->d_empty_evt(fifo->priv);

        if (fifo_get_count(fifo) >= fifo->trigger_len) {
            fifo->d_ready = (fifo->ready != 1);
            fifo->ready   = 1;
            if (fifo->d_ready && (fifo->d_ready_evt != NULL))
                fifo->d_ready_evt(fifo->priv);
        }
    }
}

void
fifo_write_evt_tagged(uint8_t tag, uint8_t val, void *priv)
{
    fifo_t *fifo = (fifo_t *) priv;

    fifo->d_full  = fifo->d_empty = 0;
    fifo->d_ready = fifo->d_overrun = 0;

    if (fifo->full) {
        fifo->d_overrun = (fifo->overrun != 1);
        fifo->overrun   = 1;
        if (fifo->d_overrun && (fifo->d_overrun_evt != NULL))
            fifo->d_overrun_evt(fifo->priv);
    } else {
        fifo->buf[fifo->end] = val;
        fifo->tag[fifo->end] = tag;
        fifo->end            = (fifo->end + 1) % fifo->len;

        if (fifo->end == fifo->start) {
            fifo->d_full = (fifo->full != 1);
            fifo->full   = 1;
            if (fifo->d_full && (fifo->d_full_evt != NULL))
                fifo->d_full_evt(fifo->priv);
        }

        fifo->d_empty = (fifo->empty != 0);
        fifo->empty = 0;
        if (fifo->d_empty && (fifo->d_empty_evt != NULL))
            fifo->d_empty_evt(fifo->priv);

        if (fifo_get_count(fifo) >= fifo->trigger_len) {
            fifo->d_ready = (fifo->ready != 1);
            fifo->ready   = 1;
            if (fifo->d_ready && (fifo->d_ready_evt != NULL))
                fifo->d_ready_evt(fifo->priv);
        }
    }
}

uint8_t
fifo_read(void *priv)
{
    fifo_t *fifo = (fifo_t *) priv;
    uint8_t ret  = 0x00;
    int     count;

    if (!fifo->empty) {
        ret         = fifo->buf[fifo->start];
        fifo->start = (fifo->start + 1) % fifo->len;

        fifo->full = 0;

        count = fifo_get_count(fifo);

        if (count < fifo->trigger_len) {
            fifo->ready = 0;

            if (count == 0)
                fifo->empty = 1;
        }
    }

    return ret;
}

uint8_t
fifo_read_tagged(uint8_t *tag, void *priv)
{
    fifo_t *fifo = (fifo_t *) priv;
    uint8_t ret  = 0x00;
    int     count;

    if (!fifo->empty) {
        ret         = fifo->buf[fifo->start];
        *tag        = fifo->tag[fifo->start];

        fifo->start = (fifo->start + 1) % fifo->len;

        fifo->full = 0;

        count = fifo_get_count(fifo);

        if (count < fifo->trigger_len) {
            fifo->ready = 0;

            if (count == 0)
                fifo->empty = 1;
        }
    } else
        *tag        = 0x00;

    return ret;
}

uint8_t
fifo_read_evt(void *priv)
{
    fifo_t *fifo = (fifo_t *) priv;
    uint8_t ret = 0x00;
    int     count;

    fifo->d_full = fifo->d_empty = 0;
    fifo->d_ready = 0;

    if (!fifo->empty) {
        ret         = fifo->buf[fifo->start];
        fifo->start = (fifo->start + 1) % fifo->len;

        fifo->d_full = (fifo->full != 0);
        fifo->full   = 0;
        if (fifo->d_full && (fifo->d_full_evt != NULL))
            fifo->d_full_evt(fifo->priv);

        count = fifo_get_count(fifo);

        if (count < fifo->trigger_len) {
            fifo->d_ready = (fifo->ready != 0);
            fifo->ready   = 0;
            if (fifo->d_ready && (fifo->d_ready_evt != NULL))
                fifo->d_ready_evt(fifo->priv);

            if (count == 0) {
                fifo->d_empty = (fifo->empty != 1);
                fifo->empty   = 1;
                if (fifo->d_empty && (fifo->d_empty_evt != NULL))
                    fifo->d_empty_evt(fifo->priv);
            }
        }
    }

    return ret;
}

uint8_t
fifo_read_evt_tagged(uint8_t *tag, void *priv)
{
    fifo_t *fifo = (fifo_t *) priv;
    uint8_t ret = 0x00;
    int     count;

    fifo->d_full = fifo->d_empty = 0;
    fifo->d_ready = 0;

    if (!fifo->empty) {
        ret         = fifo->buf[fifo->start];
        *tag        = fifo->tag[fifo->start];

        fifo->start = (fifo->start + 1) % fifo->len;

        fifo->d_full = (fifo->full != 0);
        fifo->full   = 0;
        if (fifo->d_full && (fifo->d_full_evt != NULL))
            fifo->d_full_evt(fifo->priv);

        count = fifo_get_count(fifo);

        if (count < fifo->trigger_len) {
            fifo->d_ready = (fifo->ready != 0);
            fifo->ready   = 0;
            if (fifo->d_ready && (fifo->d_ready_evt != NULL))
                fifo->d_ready_evt(fifo->priv);

            if (count == 0) {
                fifo->d_empty = (fifo->empty != 1);
                fifo->empty   = 1;
                if (fifo->d_empty && (fifo->d_empty_evt != NULL))
                    fifo->d_empty_evt(fifo->priv);
            }
        }
    } else
        *tag        = 0x00;

    return ret;
}

void
fifo_clear_overrun(void *priv)
{
    fifo_t *fifo = (fifo_t *) priv;

    fifo->d_overrun = (fifo->overrun != 0);
    fifo->overrun   = 0;
}

int
fifo_get_full(void *priv)
{
    const fifo_t *fifo = (fifo_t *) priv;

    return fifo->full;
}

int
fifo_get_d_full(void *priv)
{
    fifo_t *fifo = (fifo_t *) priv;
    int     ret  = fifo->d_full;

    fifo->d_full = 0;

    return ret;
}

int
fifo_get_empty(void *priv)
{
    const fifo_t *fifo = (fifo_t *) priv;

    return fifo->empty;
}

int
fifo_get_d_empty(void *priv)
{
    fifo_t *fifo = (fifo_t *) priv;
    int     ret  = fifo->d_empty;

    fifo->d_empty = 0;

    return ret;
}

int
fifo_get_overrun(void *priv)
{
    const fifo_t *fifo = (fifo_t *) priv;

    return fifo->overrun;
}

int
fifo_get_d_overrun(void *priv)
{
    fifo_t *fifo = (fifo_t *) priv;
    int     ret  = fifo->d_overrun;

    fifo->d_overrun = 0;

    return ret;
}

int
fifo_get_ready(void *priv)
{
    const fifo_t *fifo = (fifo_t *) priv;

    return fifo->ready;
}

int
fifo_get_d_ready(void *priv)
{
    fifo_t *fifo = (fifo_t *) priv;
    int     ret  = fifo->d_ready;

    fifo->d_ready = 0;

    return ret;
}

int
fifo_get_trigger_len(void *priv)
{
    const fifo_t *fifo = (fifo_t *) priv;

    return fifo->trigger_len;
}

void
fifo_set_trigger_len(void *priv, int trigger_len)
{
    fifo_t *fifo = (fifo_t *) priv;

    fifo->trigger_len = trigger_len;
}

void
fifo_set_len(void *priv, int len)
{
    fifo_t *fifo = (fifo_t *) priv;

    fifo->len = len;
}

void
fifo_set_d_full_evt(void *priv, void (*d_full_evt)(void *))
{
    fifo_t *fifo = (fifo_t *) priv;

    fifo->d_full_evt = d_full_evt;
}

void
fifo_set_d_empty_evt(void *priv, void (*d_empty_evt)(void *))
{
    fifo_t *fifo = (fifo_t *) priv;

    fifo->d_empty_evt = d_empty_evt;
}

void
fifo_set_d_overrun_evt(void *priv, void (*d_overrun_evt)(void *))
{
    fifo_t *fifo = (fifo_t *) priv;

    fifo->d_overrun_evt = d_overrun_evt;
}

void
fifo_set_d_ready_evt(void *priv, void (*d_ready_evt)(void *))
{
    fifo_t *fifo = (fifo_t *) priv;

    fifo->d_ready_evt = d_ready_evt;
}

void
fifo_set_priv(void *priv, void *sub_priv)
{
    fifo_t *fifo = (fifo_t *) priv;

    fifo->priv = sub_priv;
}

void
fifo_reset(void *priv)
{
    fifo_t *fifo = (fifo_t *) priv;

    fifo->start = fifo->end = 0;
    fifo->full  = fifo->overrun = 0;
    fifo->empty = 1;
    fifo->ready = 0;
}

void
fifo_reset_evt(void *priv)
{
    fifo_t *fifo = (fifo_t *) priv;

    fifo->start   = fifo->end = 0;
    fifo->full    = fifo->overrun = 0;
    fifo->empty   = 1;
    fifo->ready   = 0;
    fifo->d_full  = fifo->d_overrun = 0;
    fifo->d_empty = fifo->d_ready = 0;

    if (fifo->d_full_evt != NULL)
        fifo->d_full_evt(fifo->priv);

    if (fifo->d_overrun_evt != NULL)
        fifo->d_overrun_evt(fifo->priv);

    if (fifo->d_empty_evt != NULL)
        fifo->d_empty_evt(fifo->priv);

    if (fifo->d_ready_evt != NULL)
        fifo->d_ready_evt(fifo->priv);
}

void
fifo_close(void *priv)
{
    free(priv);
}

void *
fifo_init(int len)
{
    void *fifo = NULL;

    if (len == 64)
        fifo = calloc(1, sizeof(fifo64_t));
    else if (len == 16)
        fifo = calloc(1, sizeof(fifo16_t));
    else {
        fatal("FIFO  : Invalid FIFO length: %i\n", len);
        return NULL;
    }

    if (fifo == NULL)
        fatal("FIFO%i: Failed to allocate memory for the FIFO\n", len);
    else
        ((fifo_t *) fifo)->len = len;

    return fifo;
}


enum {
    SERIAL_INT_LSR       = 1,
    SERIAL_INT_TIMEOUT   = 2,
    SERIAL_INT_RECEIVE   = 4,
    SERIAL_INT_TRANSMIT  = 8,
    SERIAL_INT_MSR       = 16,
    SERIAL_INT_RX_DMA_TC = 32,
    SERIAL_INT_TX_DMA_TC = 64
};
void
serial_do_irq(serial_t *dev, int set)
{
    if (dev->irq != 0xff) {
        if (set || (dev->irq_state != !!set))
            picint_common(1 << dev->irq, !!(dev->type >= SERIAL_16450), set, &dev->irq_state);
        if (dev->type < SERIAL_16450)
            dev->irq_state = !!set;
    }
}

void
serial_update_ints(serial_t *dev)
{
    /* TODO: The IRQ priorities are 6 - we need to find a way to treat timeout and receive
             as equal and still somehow distinguish them. */
    uint8_t ier_map[7] = { 0x04, 0x01, 0x01, 0x02, 0x08, 0x40, 0x80 };
    uint8_t iir_map[7] = { 0x06, 0x0c, 0x04, 0x02, 0x00, 0x0e, 0x0a };

    dev->iir = (dev->iir & 0xf0) | 0x01;

    for (uint8_t i = 0; i < 7; i++) {
        if ((dev->ier & ier_map[i]) && (dev->int_status & (1 << i))) {
            dev->iir = (dev->iir & 0xf0) | iir_map[i];
            break;
        }
    }

    serial_do_irq(dev, !(dev->iir & 0x01) && ((dev->mctrl & 8) || ((dev->type == SERIAL_8250_PCJR_3F8) || (dev->type == SERIAL_8250_PCJR_2F8))));
}

static void
serial_clear_timeout(serial_t *dev)
{
    /* Disable timeout timer and clear timeout condition. */
    timer_disable(&dev->timeout_timer);
    dev->int_status &= ~SERIAL_INT_TIMEOUT;
    serial_update_ints(dev);
}

static void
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

static void
serial_receive_timer(void *priv)
{
    serial_t *dev = (serial_t *) priv;

    serial_log("serial_receive_timer()\n");

    timer_on_auto(&dev->receive_timer, /* dev->bits * */ dev->transmit_period);

    if (dev->fifo_enabled) {
        /* FIFO mode. */
        if (dev->out_new != 0xffff) {
            /* We have received a byte into the RSR. */

            /* Clear FIFO timeout. */
            serial_clear_timeout(dev);

            fifo_write_evt((uint8_t) (dev->out_new & 0xff), dev->rcvr_fifo);
            dev->out_new = 0xffff;

#if 0
            pclog("serial_receive_timer(): lsr = %02X, ier = %02X, iir = %02X, int_status = %02X\n",
                  dev->lsr, dev->ier, dev->iir, dev->int_status);
#endif

            timer_on_auto(&dev->timeout_timer, 4.0 * dev->bits * dev->transmit_period);
        }
    } else {
        /* Non-FIFO mode. */
        if (dev->out_new != 0xffff) {
            /* We have received a byte into the RSR. */
            serial_log("Byte received: %04X\n", dev->out_new);

            /* Indicate overrun. */
            if (dev->lsr & 0x01)
                dev->lsr |= 0x02;

            dev->dat = (uint8_t) (dev->out_new & 0xff);
            dev->out_new = 0xffff;

            /* Raise Data Ready interrupt. */
            dev->lsr |= 0x01;
            dev->int_status |= SERIAL_INT_RECEIVE;
            if (dev->lsr & 0x02)
                dev->int_status |= SERIAL_INT_LSR;

            serial_update_ints(dev);
        }
    }
}

static void
serial_timeout_timer(void *priv)
{
    serial_t *dev = (serial_t *) priv;

    serial_log("serial_timeout_timer()\n");

    /* A delayed callback must not invent a byte after reset/mode change. */
    if (!dev->fifo_enabled) {
        serial_clear_timeout(dev);
        return;
    }
    if (fifo_get_empty(dev->rcvr_fifo)) {
        serial_sync_fifo_receive(dev);
        return;
    }

    dev->lsr |= 0x01;
    dev->int_status |= SERIAL_INT_TIMEOUT;
    serial_update_ints(dev);
}

static void
serial_reset_fifo(serial_t *dev)
{
    serial_clear_timeout(dev);
    fifo_reset_evt(dev->xmit_fifo);
    fifo_reset_evt(dev->rcvr_fifo);

    serial_update_ints(dev);
}

void
serial_write(uint16_t addr, uint8_t val, void *priv)
{
    serial_t *dev = (serial_t *) priv;
    uint8_t   new_msr;
    uint8_t   old;

    serial_log("UART: [%04X:%08X] Write %02X to port %02X\n", CS, cpu_state.pc, val, addr);

    cycles -= ISA_CYCLES(8);

    switch (addr & 7) {
        case 0:
            if (dev->lcr & 0x80) {
                dev->dlab = (dev->dlab & 0xff00) | val;
                serial_transmit_period(dev);
                serial_update_speed(dev);
                return;
            }

            if (dev->fifo_enabled && (fifo_get_count(dev->xmit_fifo) < 16)) {
                /* FIFO mode, begin transmitting. */
                timer_on_auto(&dev->transmit_timer, dev->transmit_period);
                dev->transmit_enabled |= 1; /* Start moving. */
                fifo_write_evt(val, dev->xmit_fifo);
            } else if (!dev->fifo_enabled) {
                /* Indicate THR is no longer empty. */
                dev->lsr &= 0x9f;
                dev->int_status &= ~SERIAL_INT_TRANSMIT;
                serial_update_ints(dev);

                /* Non-FIFO mode, begin transmitting. */
                timer_on_auto(&dev->transmit_timer, dev->transmit_period);
                dev->transmit_enabled |= 1; /* Start moving. */
                dev->thr = val;
                dev->thr_empty = 0;
            }
            break;
        case 1:
            if (dev->lcr & 0x80) {
                dev->dlab = (dev->dlab & 0x00ff) | (val << 8);
                serial_transmit_period(dev);
                serial_update_speed(dev);
                return;
            }
            if ((val & 2) && (dev->lsr & 0x20))
                dev->int_status |= SERIAL_INT_TRANSMIT;
            dev->ier = val & 0xf;
            serial_update_ints(dev);
            break;
        case 2:
            if (dev->type >= SERIAL_16550) {
                if ((val ^ dev->fcr) & 0x01)
                    serial_reset_fifo(dev);
                dev->fcr          = val & 0xf9;
                dev->fifo_enabled = val & 0x01;
                /* TODO: When switching modes, shouldn't we reset the LSR
                         based on the new conditions? */
                if (!dev->fifo_enabled) {
                    fifo_reset(dev->xmit_fifo);
                    fifo_reset(dev->rcvr_fifo);
                    dev->lsr &= ~0x01;
                    dev->int_status &= ~SERIAL_INT_RECEIVE;
                    serial_clear_timeout(dev);
                    break;
                }
                if (val & 0x02) {
                    if (dev->fifo_enabled)
                        fifo_reset_evt(dev->rcvr_fifo);
                    else
                        fifo_reset(dev->rcvr_fifo);
                    serial_clear_timeout(dev);
                }
                if (val & 0x04) {
                    if (dev->fifo_enabled)
                        fifo_reset_evt(dev->xmit_fifo);
                    else
                        fifo_reset(dev->xmit_fifo);
                }
                switch ((val >> 6) & 0x03) {
                    case 0:
                        fifo_set_trigger_len(dev->rcvr_fifo, 1);
                        break;
                    case 1:
                        fifo_set_trigger_len(dev->rcvr_fifo, 4);
                        break;
                    case 2:
                        fifo_set_trigger_len(dev->rcvr_fifo, 8);
                        break;
                    case 3:
                        fifo_set_trigger_len(dev->rcvr_fifo, 14);
                        break;

                    default:
                        break;
                }
                fifo_set_trigger_len(dev->xmit_fifo, 16);
                dev->out_new = 0xffff;
                serial_log("FIFO now %sabled\n", dev->fifo_enabled ? "en" : "dis");
            }
            break;
        case 3:
            old      = dev->lcr;
            dev->lcr = val;
            if ((old ^ val) & 0x3f) {
                /* Data bits + start bit. */
                dev->bits = ((dev->lcr & 0x03) + 5) + 1;
                /* Stop bits. */
                dev->bits++; /* First stop bit. */
                if (dev->lcr & 0x04)
                    dev->bits++; /* Second stop bit. */
                /* Parity bit. */
                if (dev->lcr & 0x08)
                    dev->bits++;

                serial_transmit_period(dev);
                serial_update_speed(dev);

                if (dev->sd && dev->sd->lcr_callback)
                    dev->sd->lcr_callback(dev, dev->sd->priv, dev->lcr);
            }
            break;
        case 4:
            if ((val & 2) && !(dev->mctrl & 2)) {
                if (dev->sd && dev->sd->rcr_callback) {
                    serial_log("RTS toggle callback\n");
                    dev->sd->rcr_callback(dev, dev->sd->priv);
                }
            }
            if (!(val & 8) && (dev->mctrl & 8))
                serial_do_irq(dev, 0);
            if ((val ^ dev->mctrl) & 0x10)
                serial_reset_fifo(dev);
            if (dev->sd && dev->sd->dtr_callback && (val ^ dev->mctrl) & 1)
                dev->sd->dtr_callback(dev, val & 1, dev->sd->priv);
            dev->mctrl = val & 0x1f;
            if (val & 0x10) {
                new_msr = (val & 0x0c) << 4;
                new_msr |= (val & 0x02) ? 0x10 : 0;
                new_msr |= (val & 0x01) ? 0x20 : 0;

                if ((dev->msr ^ new_msr) & 0x10)
                    new_msr |= 0x01;
                if ((dev->msr ^ new_msr) & 0x20)
                    new_msr |= 0x02;
                if ((dev->msr ^ new_msr) & 0x80)
                    new_msr |= 0x08;
                if ((dev->msr & 0x40) && !(new_msr & 0x40))
                    new_msr |= 0x04;

                dev->msr = new_msr;

                if (dev->msr & 0x0f) {
                    dev->int_status |= SERIAL_INT_MSR;
                    serial_update_ints(dev);
                }

                /* TODO: Why reset the FIFO's here?! */
                fifo_reset(dev->xmit_fifo);
                fifo_reset(dev->rcvr_fifo);
                serial_sync_fifo_receive(dev);
            }
            break;
        case 5:
            dev->lsr = (dev->lsr & 0xe0) | (val & 0x1f);
            if (dev->lsr & 0x01)
                dev->int_status |= SERIAL_INT_RECEIVE;
            if (dev->lsr & 0x1e)
                dev->int_status |= SERIAL_INT_LSR;
            if (dev->lsr & 0x20)
                dev->int_status |= SERIAL_INT_TRANSMIT;
            serial_update_ints(dev);
            break;
        case 6:
#if 0
            dev->msr = (val & 0xf0) | (dev->msr & 0x0f);
            dev->msr = val;
#endif
            /* The actual condition bits of the MSR are read-only, but the delta bits are
               undocumentedly writable, and the PCjr BIOS uses them to raise MSR interrupts. */
            dev->msr = (dev->msr & 0xf0) | (val & 0x0f);
            if (dev->msr & 0x0f)
                dev->int_status |= SERIAL_INT_MSR;
            serial_update_ints(dev);
            break;
        case 7:
            if (dev->type >= SERIAL_16450)
                dev->scratch = val;
            break;
        default:
            break;
    }
}

uint8_t
serial_read(uint16_t addr, void *priv)
{
    serial_t *dev = (serial_t *) priv;
    uint8_t   ret = 0;

    cycles -= ISA_CYCLES(8);

    switch (addr & 7) {
        case 0:
            if (dev->lcr & 0x80) {
                ret = dev->dlab & 0xff;
                break;
            }

            if (dev->fifo_enabled) {
                /* FIFO mode. */
                serial_clear_timeout(dev);
                ret = fifo_read_evt(dev->rcvr_fifo);
                serial_sync_fifo_receive(dev);

                if (dev->lsr & 0x01)
                    timer_on_auto(&dev->timeout_timer, 4.0 * dev->bits * dev->transmit_period);
            } else {
                /* Non-FIFO mode. */
                ret = dev->dat;

                /* Always clear Data Ready interrupt. */
                dev->lsr &= 0xfe;
                dev->int_status &= ~SERIAL_INT_RECEIVE;
                serial_update_ints(dev);
            }

            serial_log("Read data: %02X\n", ret);
            break;
        case 1:
            if (dev->lcr & 0x80)
                ret = (dev->dlab >> 8) & 0xff;
            else
                ret = dev->ier;
            break;
        case 2:
            ret = dev->iir;
            if ((ret & 0xe) == 2) {
                dev->int_status &= ~SERIAL_INT_TRANSMIT;
                serial_update_ints(dev);
            }
            if (dev->fcr & 1)
                ret |= 0xc0;
            break;
        case 3:
            ret = dev->lcr;
            break;
        case 4:
            ret = dev->mctrl;
            break;
        case 5:
            serial_sync_fifo_receive(dev);
            ret = dev->lsr;
            if (dev->lsr & 0x1f)
                dev->lsr &= ~0x1e;
            dev->int_status &= ~SERIAL_INT_LSR;
            serial_update_ints(dev);
            break;
        case 6:
            if (dev->mctrl & 0x10)
                ret = dev->msr;
            else
                ret = dev->msr | dev->msr_set;
            dev->msr &= ~0x0f;
            dev->int_status &= ~SERIAL_INT_MSR;
            serial_update_ints(dev);
            break;
        case 7:
            ret = dev->scratch;
            break;
        default:
            break;
    }

    serial_log("UART: [%04X:%08X] Read %02X from port %02X\n", CS, cpu_state.pc, ret, addr);
    return ret;
}

static void
serial_rcvr_d_empty_evt(void *priv)
{
    serial_t *dev = (serial_t *) priv;

    dev->lsr = (dev->lsr & 0xfe) | (fifo_get_empty(dev->rcvr_fifo) ? 0 : 1);
}

static void
serial_rcvr_d_overrun_evt(void *priv)
{
    serial_t *dev = (serial_t *) priv;

    dev->lsr = (dev->lsr & 0xfd) | (fifo_get_overrun(dev->rcvr_fifo) << 1);
}

static void
serial_rcvr_d_ready_evt(void *priv)
{
    serial_t *dev = (serial_t *) priv;

    dev->int_status = (dev->int_status & ~SERIAL_INT_RECEIVE) |
                      (fifo_get_ready(dev->rcvr_fifo) ? SERIAL_INT_RECEIVE : 0);
    serial_update_ints(dev);
}

static void
serial_xmit_d_empty_evt(void *priv)
{
    serial_t *dev = (serial_t *) priv;
    uint8_t is_empty = dev->fifo_enabled ? fifo_get_empty(dev->xmit_fifo) : dev->thr_empty;

    dev->lsr = (dev->lsr & 0x9f) | (is_empty << 5) | ((dev->txsr_empty && is_empty) << 6);
    dev->int_status = (dev->int_status & ~SERIAL_INT_TRANSMIT) | (is_empty ? SERIAL_INT_TRANSMIT : 0);
}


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
