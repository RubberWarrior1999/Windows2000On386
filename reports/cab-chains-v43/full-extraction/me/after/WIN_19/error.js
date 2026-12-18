
//////////////////////////////////////////////////////////////////////////////////////
// Functions in this file contains handler for error pages
//////////////////////////////////////////////////////////////////////////////////////

function ErrorSkipBtnHandler()
{
    window.external.Hangup();
    PopCKPT();
    GoCancel();
}

// dial error page
function DialErrorNextBtnHandler() 
{
    GoToDialingPage();
}

// Connection Interrupt page next button handler
// Cnncterr.htm error page
function CnncterrNextBtnHandler() 
{
    if (g.Callwait != null)
    {
        TapiObj.set_CallWaiting = g.Callwait.value;
    }
    DialErrorNextBtnHandler();
}

var L_EnterValidPhoneNumber_Text = "Cannot delete entire phone number.";
function CheckPhoneNumer(phoneNumber)
{
    if (phoneNumber.length == 0)
    {
        return false;
    }
    return true;
}

// Toobusy page next button handler
// Toobusy.htm error page
function ToobusyNextBtnHandler() 
{
    if (CheckPhoneNumer(g.edtPhoneNumber.value))
    {
        window.external.set_DialNumber(g.edtPhoneNumber.value);
        DialErrorNextBtnHandler();
    }
    else
    {
        g.edtPhoneNumber.value = window.external.get_DialNumber;
        g.error_mesg.innerHTML = L_EnterValidPhoneNumber_Text;
        g.error_mesg.style.display="inline";
    }
}

function DefaultErr_LoadMe()
{
    InitFrameRef();
    InitButtons();
    try
    {
        if(g.btnRestore != null) 
        {
              g.btnRestore.onmouseover = HandleButtonMouseOver;
              g.btnRestore.onmouseout = HandleButtonMouseOut;
              g.btnRestore.className="buttons";
        } 
    } catch (e) {}

    g.btnNext.focus();
    g.btnNext.onclick = DialErrorNextBtnHandler;
    g.btnSkip.onclick = ErrorSkipBtnHandler;
}

function Cnncterr_LoadMe()
{
    DefaultErr_LoadMe();
    g.btnNext.onclick = CnncterrNextBtnHandler;
    if (g.Callwait != null)
        g.Callwait.value = TapiObj.get_CallWaiting;
}

function Toobusy_LoadMe()
{
    DefaultErr_LoadMe();
    g.edtPhoneNumber.value = window.external.get_DialNumber;
    g.btnNext.onclick = ToobusyNextBtnHandler;
}

// ins error page
function ISPInsError_NextBtnHandler() 
{
    PopCKPT();
    GoNavigate(CKPT_OEMCUST);
}
function ISPInsError_LoadMe()
{
    DefaultErr_LoadMe();
    g.ins_ISPName1.innerText = window.external.get_ISPName;
    g.ins_ISPName2.innerText = window.external.get_ISPName;
    g.btnNext.onclick = ISPInsError_NextBtnHandler;
}

// noanswer page next button handler
// noanswer.htm error page
function NoAnswNextBtnHandler() 
{
    if (CheckPhoneNumer(g.edtPhoneNumber.value))
    {
        window.external.set_DialNumber(g.edtPhoneNumber.value);
        DialErrorNextBtnHandler();
    }
    else
    {
        g.edtPhoneNumber.value = window.external.get_DialNumber;
        g.error_mesg.innerHTML = L_EnterValidPhoneNumber_Text;
        g.error_mesg.style.display="inline";
    }

}

function NoAnsw_LoadMe()
{
    DefaultErr_LoadMe();
    g.edtPhoneNumber.value = window.external.get_DialNumber;
    g.btnNext.onclick = NoAnswNextBtnHandler;
}

// noanswer page next button handler
// noanswer.htm error page
function NoModemBtnHandler() 
{
    window.external.Finish();
}
function NoModem_LoadMe()
{
    DefaultErr_LoadMe();
    g.btnNext.onclick = NoModemBtnHandler;
}

function Pulse_LoadMe()
{
    DefaultErr_LoadMe();
    if (1 == TapiObj.set_PhoneSystem)
        g.tone.checked = true;
    else
        g.pulse.checked = true;
}

function PbErr_LoadMe()
{
    InitFrameRef();
    InitButtons();

    g.btnBack.focus();
    g.btnBack.onclick = window.parent.SimpleNavBack;
}
