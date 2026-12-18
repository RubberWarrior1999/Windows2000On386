/* MinGW's WDM header references this unused power union even for NT5 targets.
   It occupies the existing four-byte SystemContext slot; this driver never
   handles power IRPs or reads this member. Keep the actual used ABI checked. */
typedef union {unsigned long ContextAsUlong;} SYSTEM_POWER_STATE_CONTEXT;
#include <ddk/ntddk.h>
#include <stddef.h>
_Static_assert(sizeof(void*)==4,"x86 only");
_Static_assert(offsetof(DRIVER_OBJECT,MajorFunction)==56,"NT5 DRIVER_OBJECT ABI");
_Static_assert(offsetof(IRP,AssociatedIrp.SystemBuffer)==12,"buffered IRP ABI");
_Static_assert(offsetof(IRP,IoStatus)==24,"IO_STATUS ABI");
_Static_assert(offsetof(IRP,Tail.Overlay.CurrentStackLocation)==96,"stack location ABI");
_Static_assert(sizeof(IO_STACK_LOCATION)==36,"x86 stack ABI");
_Static_assert(offsetof(IO_STACK_LOCATION,Parameters.DeviceIoControl.IoControlCode)==12,"IOCTL ABI");
#define REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN,0x800,METHOD_BUFFERED,FILE_READ_DATA)
typedef struct {ULONG c0,c1,c2,c3;LARGE_INTEGER q0,q1;} SAMPLE;
typedef struct {ULONG magic,count;LARGE_INTEGER frequency;SAMPLE sample[64];} RESULT;
static UNICODE_STRING link;
static USHORT pit(void){UCHAR lo,hi;__asm__ volatile("xorb %%al,%%al;outb %%al,$0x43;inb $0x40,%%al":"=a"(lo)::"memory");__asm__ volatile("inb $0x40,%%al":"=a"(hi)::"memory");return (USHORT)(lo|((USHORT)hi<<8));}
static NTSTATUS NTAPI dispatch(PDEVICE_OBJECT dev,PIRP irp){
    PIO_STACK_LOCATION s=IoGetCurrentIrpStackLocation(irp);NTSTATUS status=STATUS_SUCCESS;ULONG bytes=0,i;
    (void)dev;
    if(s->MajorFunction==IRP_MJ_DEVICE_CONTROL){
        if(s->Parameters.DeviceIoControl.IoControlCode!=REQUEST)status=STATUS_INVALID_DEVICE_REQUEST;
        else if(s->Parameters.DeviceIoControl.OutputBufferLength<sizeof(RESULT)||!irp->AssociatedIrp.SystemBuffer)status=STATUS_BUFFER_TOO_SMALL;
        else{
            RESULT*r=irp->AssociatedIrp.SystemBuffer;ULONG flags;
            r->magic=0x63335049;r->count=64;KeQueryPerformanceCounter(&r->frequency);
            for(i=0;i<64;i++){
                SAMPLE*x=&r->sample[i];
                __asm__ volatile("pushfl;popl %0;cli":"=r"(flags)::"memory");
                x->c0=pit();x->q0=KeQueryPerformanceCounter(0);x->c1=pit();
                x->c2=pit();x->q1=KeQueryPerformanceCounter(0);x->c3=pit();
                __asm__ volatile("pushl %0;popfl"::"r"(flags):"memory","cc");
            }
            bytes=sizeof(RESULT);
        }
    }else if(s->MajorFunction!=IRP_MJ_CREATE&&s->MajorFunction!=IRP_MJ_CLOSE)status=STATUS_INVALID_DEVICE_REQUEST;
    irp->IoStatus.Status=status;irp->IoStatus.Information=bytes;IoCompleteRequest(irp,IO_NO_INCREMENT);return status;
}
static VOID NTAPI unload(PDRIVER_OBJECT d){IoDeleteSymbolicLink(&link);IoDeleteDevice(d->DeviceObject);}
NTSTATUS NTAPI DriverEntry(PDRIVER_OBJECT d,PUNICODE_STRING registry){
    UNICODE_STRING name;PDEVICE_OBJECT dev;NTSTATUS status;(void)registry;
    /* This fixture is admitted only for the independently checked UP guest. */
    if(KeQueryActiveProcessors()!=1)return STATUS_NOT_SUPPORTED;
    RtlInitUnicodeString(&name,L"\\Device\\V63Pit");RtlInitUnicodeString(&link,L"\\DosDevices\\V63Pit");
    status=IoCreateDevice(d,0,&name,FILE_DEVICE_UNKNOWN,0,FALSE,&dev);if(!NT_SUCCESS(status))return status;
    d->MajorFunction[IRP_MJ_CREATE]=dispatch;d->MajorFunction[IRP_MJ_CLOSE]=dispatch;d->MajorFunction[IRP_MJ_DEVICE_CONTROL]=dispatch;d->DriverUnload=unload;
    status=IoCreateSymbolicLink(&link,&name);if(!NT_SUCCESS(status)){IoDeleteDevice(dev);return status;}
    dev->Flags&=~DO_DEVICE_INITIALIZING;return STATUS_SUCCESS;
}
