var PAGE_DIAL_READY = 40;
var PAGE_DIAL_UP    = 41;

var gNextChkPt = 0;

var APP_OOBE_MODE    = 0;
var APP_REG_MODE     = 4;
var REMIND_REG       = 0;
var REMIND_ISP       = 1;

// Localization strings
var L_REGSRV_Text   = "the registration server";
var L_REGCOM_Text   = "Registering your computer... ";

function GoToDialingPage()
{
    if (APP_REG_MODE & window.external.Directions.get_AppMode())
    {
        g.navigate(g_OOBEDir + "regsetup\\rregdial.htm");
    }
    else
    {
        DisableAllButtons();
        switch (g_CurrentCKPT)
        {
            case CKPT_MIGDIAL:
                //alert("CKPT_MIGDIAL");
                g.navigate(g_OOBEDir + "setup\\migdial.htm");
                break;
            case CKPT_REFDIAL:
                //alert("CKPT_REFDIAL");
                // already downloaded offer
                if (true == StatusObj.get_Status(REFERALDLCOMPLETED))
                {
                    GoNavigate(CKPT_MIGLIST);
                }
                else
                {
                    g.navigate(g_OOBEDir + "setup\\refdial.htm");
                }
                break;
            case CKPT_REGDIAL:
                //alert("CKPT_REGDIAL");
                g.navigate(g_OOBEDir + "setup\\regdial.htm");
                break;
            case CKPT_ISPDIAL:
                //alert("CKPT_ISPDIAL");
                g.navigate(g_OOBEDir + "setup\\dialup.htm");
                break;
            default:
                //alert("CKPT_REGDIAL ?");
                break;
        }
    }
}
//////////////////////////////////////////////////////////////////////////////////////
// Next Button Handler
//////////////////////////////////////////////////////////////////////////////////////
function Dial_NextBtnHandler()
{
    switch (gCurrPage)
    {
        case PAGE_DIAL_READY:
        {
            if (g.DialRdy_ctrl1.style.visibility=="visible")
            {
                TapiObj.set_AreaCode = g.edtAreaCode.value;
                TapiObj.set_CountryIndex = g.selCountry.selectedIndex;

                // If Touch tone is checked
                if (g.PulseToneDialing.style.visibility != "hidden")
                {
                    if (g.radioTouchToneYes.checked)
                        TapiObj.set_PhoneSystem = 1;
                    else
                        TapiObj.set_PhoneSystem = 0;
                }

            }
            if (window.external.CheckPhoneBook("msobe.isp"))
            {
                GoToDialingPage();
            }
            else
            {
                if (APP_REG_MODE & window.external.Directions.get_AppMode())
                {
                    g.navigate("regerror\\rpberr.htm");
                }
                else
                {

                    if (g_CurrentCKPT == CKPT_ISPDIAL)
                    {
                        g.navigate("isperror\\isppberr.htm");
                    }
                    else
                    {
                        g.navigate("error\\pberr.htm");
                    }
                }
            }
            break;
        }
        case PAGE_DIAL_UP:
        {
            break;
        }
    }


}

var g_IgnoreDialErr = false;
//////////////////////////////////////////////////////////////////////////////////////
// Back Button Handler
//////////////////////////////////////////////////////////////////////////////////////
function Dial_BackBtnHandler()
{
    switch (gCurrPage)
    {
        case PAGE_DIAL_READY:
        {
            break;
        }
        case PAGE_DIAL_UP:
        {
            g_IgnoreDialErr = true;
            ResetDialing();
            GoBack();
            break;
        }
    }

}

//////////////////////////////////////////////////////////////////////////////////////
// Next Button Handler
//////////////////////////////////////////////////////////////////////////////////////
function Dial_SkipBtnHandler()
{
    PopCKPT(CKPT_ISPDIAL); // Pop all possible dial ready checkpoint
    PopCKPT(CKPT_REGDIAL);

    switch (gCurrPage)
    {
        case PAGE_DIAL_READY:
        {
            GoCancel();
            break;
        }
        case PAGE_DIAL_UP:
        {
            ResetDialing();
            GoCancel();
            break;
        }
    }
}

//////////////////////////////////////////////////////////////////////////////////////
// Dial Ready page for OEM, ISP, MSN dialing.
//////////////////////////////////////////////////////////////////////////////////////
function DialRdy_LoadMe()
{

    gCurrPage = PAGE_DIAL_READY;
    InitFrameRef();
    if (g != null)
    {
        g_FirstFocusElement = g.btnNext;
        g_FirstFocusElement.focus();
    }

    InitButtons();

    var fTapi = TapiObj.IsTAPIConfigured;
    if (!fTapi && !g_bTapiDone)
    {
        g.DialRdy_ctrl1.style.visibility="visible";
        if(g_CountryIdx < 0)
        {
            g_CountryIdx = TapiObj.get_CountryIndex;
        }
        g.edtAreaCode.value    = TapiObj.get_AreaCode;

        g.selCountry.selectedIndex = g_CountryIdx;

        if(1 == TapiObj.get_PhoneSystem)
            g.radioTouchToneYes.checked = true; //touch tone
        else
            g.radioTouchToneNo.checked = true; //rotary
    }



    g.btnNext.onclick = Dial_NextBtnHandler;
    g.btnSkip.onclick = Dial_SkipBtnHandler;
}

//////////////////////////////////////////////////////////////////////////////////////
// Dial Ready page for OEM, ISP, MSN dialing.
//////////////////////////////////////////////////////////////////////////////////////
var L_PostToOEMandMS_Text = "Windows will now dial a telephone number to register your new computer with Microsoft and";
var L_PostToOEM_Text      = "Windows will now dial a telephone number to register your new computer with";
var L_PeriodSpace_Text=". ";
var OemNameStr= " " + window.external.Signup.get_OEMName();

function RegDialRdy_LoadMe()
{
    DialRdy_LoadMe();
    if (1 == RegisterObj.get_PostToOEM)
    {
        if (g_PostToOEM)
        {
            if (g_PostToMS)
            {
                g.RegDialReadyIntro.innerText = L_PostToOEMandMS_Text + OemNameStr + L_PeriodSpace_Text;
            }
            else
            {
                g.RegDialReadyIntro.innerText = L_PostToOEM_Text + OemNameStr + L_PeriodSpace_Text;
            }
        }
    }
}
//////////////////////////////////////////////////////////////////////////////////////
// regdial.htm - Dialing into registration server
//////////////////////////////////////////////////////////////////////////////////////
function RegDial_LoadMe()
{
    gCurrPage = PAGE_DIAL_UP;
    InitFrameRef();
    g.btnNext.disabled = true;
    if (g != null)
    {
        g_FirstFocusElement = g.btnBack;
    }

    InitButtons();

    setTimeout("DoRegistrationDial()" , 40);

    g.btnNext.onclick = Dial_NextBtnHandler;
    g.btnBack.onclick = Dial_BackBtnHandler;
    g.btnSkip.onclick = Dial_SkipBtnHandler;

}

function DoRegistrationDial()
{
    g_IgnoreDialErr = false;
    window.external.Dial(CONNECTED_REGISTRATION, "reg.isp");
}


//////////////////////////////////////////////////////////////////////////////////////
// dialup.htm
//////////////////////////////////////////////////////////////////////////////////////
function Dialup_LoadMe()
{
    gCurrPage = PAGE_DIAL_UP;
    InitFrameRef();
    g.btnNext.disabled = true;
    if (g != null)
    {
        g_FirstFocusElement = g.btnBack;
    }

    InitButtons();

    setTimeout("DoDialExternal()" , 40);

    g.btnNext.onclick = Dial_NextBtnHandler;
    g.btnBack.onclick = Dial_BackBtnHandler;
    g.btnSkip.onclick = Dial_SkipBtnHandler;

}

function ResetDialing()
{
    g_bRedial = false;
    g_LineProblem = 0;
    g_bFirstServerError = true;
    g_strISPFile = "";
    window.external.Hangup();
}


function SetDialing(strISPFile)
{
    g_strISPFile = strISPFile;

    g_DialCKPT = g_CurrentCKPT;

    g_ModalDialogUp = false;
}


function DoDialExternal()
{
    SetDialing("msobe.isp");

    DoDial();
}


function DoDial()
{
    g_IgnoreDialErr = false;
    if (g_bRedial)
    {
        window.external.ReDial(CONNECTED_ISP_SIGNUP, g_strISPFile);
    }
    else
    {
        window.external.Dial(CONNECTED_ISP_SIGNUP, g_strISPFile);
    }
}


function Redial()
{
    DoDial();
}


<!--REQUIRED FUNCTION NAME-->
function OnDialing()
{
    // Called when dial with CONNECTED_REGISTRATION

    switch (g_CurrentCKPT)
    {
        case CKPT_REGDIAL:
            if (g != null && g.spnISPName != null)
            {
                g.spnISPName.innerText = L_REGSRV_Text;
            }
            if (g != null && g.spnDialing != null)
            {
                g.spnDialing.innerText = window.external.get_DialNumber;
            }
            break;
    }

}

<!--REQUIRED FUNCTION NAME-->
function OnConnecting()
{
    // Called when dial with CONNECTED_REGISTRATION

    switch (g_CurrentCKPT)
    {
        case CKPT_REGDIAL:
            if (g != null && g.spnRegDialStatus != null)
                g.spnRegDialStatus.innerText = L_REGCOM_Text;
            break;
    }
}

<!--REQUIRED FUNCTION NAME-->
function OnConnected()
{
    // Called when dial with CONNECTED_REGISTRATION
    g_bTapiDone = true;

    switch (g_CurrentCKPT)
    {
        case CKPT_REGDIAL:
            if (g_PostToMS)
            {
                window.external.PostRegData(POST_TO_MS);
                StatusObj.set_Status(MS_REGISTRATION, true);
            }
            if (g_PostToOEM)
            {
                if (0 == RegisterObj.get_OEMAddRegPage)
                {
                    window.external.PostRegData(POST_TO_OEM);
                    StatusObj.set_Status(OEM_REGISTRATION, true);
                    g_IgnoreDialErr = true;
                    PopCKPT(CKPT_REGDIAL);
                    PopCKPT(CKPT_REGISTER3);
                    PopCKPT(CKPT_REGISTER1);
                    GoNavigate(CKPT_ISPSIGNUP);
                }
                else
                {
                    //
                    // OEM should set the OEM_REGISTRATION once user has completed registration
                    // on the oemadd.htm by calling StatusObj.set_Status(OEM_REGISTRATION, true)
                    //
                    g_IgnoreDialErr = true;

                    if (APP_REG_MODE & window.external.Directions.get_AppMode())
                    {
                        g.navigate(g_OOBEDir + "html\\oemreg\\roemadd.htm");
                    }
                    else
                    {
                        g.navigate(g_OOBEDir + "html\\oemreg\\oemadd.htm");
                    }
                }
            }
            else
            {
                g_IgnoreDialErr = true;

                PopCKPT(CKPT_REGDIAL);
                PopCKPT(CKPT_REGISTER3);
                PopCKPT(CKPT_REGISTER1);
                GoNavigate(CKPT_ISPSIGNUP);
            }
            if ((g_PostToMS && g_PostToOEM && (1 == RegisterObj.get_PostToOEM)) ||
                ((0 == RegisterObj.get_PostToOEM) && g_PostToMS))
            {
                if (APP_OOBE_MODE == window.external.Directions.get_AppMode())
                {
                    // If user register both MS and OEM or
                    // if user register MS while OEM disable posting,
                    // then we won't remind user
                    window.external.StopRemind(REMIND_REG);
                }
                else
                {
                    // If user register both MS and OEM or
                    // if user register MS while OEM disable posting,
                    // reminder has already created, need to delete it
                    window.external.DeleteRemind(REMIND_REG);
                }
            }
            break;
    }

}

<!--REQUIRED FUNCTION NAME-->
function OnDownloading()
{
}

<!--REQUIRED FUNCTION NAME-->
function OnDisconnect()
{

}


<!--REQUIRED FUNCTION NAME-->
function OnDialingError(derr)
{
    if (g_IgnoreDialErr)
        return;

    window.external.Hangup();

    // Called when dial with CONNECTED_REGISTRATION
    if (APP_REG_MODE & window.external.Directions.get_AppMode())
    {
        switch (derr)
        {
         case DERR_PORT_OR_DEVICE:
         case DERR_PORT_ALREADY_OPEN:
         case DERR_HARDWARE_FAILURE:
         case DERR_DIALTONE:
            g.navigate(g_OOBEDir + "regerror\\rdtone.htm");
            break;

         case DERR_BUSY:
            g.navigate(g_OOBEDir + "regerror\\rtoobusy.htm");
            break;

         case DERR_VOICEANSWER:
         case DERR_PPP_TIMEOUT:
            g.navigate(g_OOBEDir + "regerror\\rhndshk.htm");
            break;

         case DERR_NO_CARRIER:
            g.navigate(g_OOBEDir + "regerror\\rpulse.htm");
            break;

         case DERR_REMOTE_DISCONNECT:
            g.navigate(g_OOBEDir + "regerror\\rcnterr.htm");
            break;

         case DERR_NOANSWER:
            g.navigate(g_OOBEDir + "regerror\\rnoansw.htm");
            break;

         default:
            g.navigate(g_OOBEDir + "regerror\\rhndshk.htm");
            break;
        }
    }
    else
    {

        switch (derr)
        {
         case DERR_PORT_OR_DEVICE:
         case DERR_PORT_ALREADY_OPEN:
         case DERR_HARDWARE_FAILURE:
         case DERR_DIALTONE:
            g.navigate(g_OOBEDir + "error\\dialtone.htm");
            break;

         case DERR_BUSY:
            g.navigate(g_OOBEDir + "error\\toobusy.htm");
            break;

         case DERR_VOICEANSWER:
         case DERR_PPP_TIMEOUT:
            g.navigate(g_OOBEDir + "error\\hndshake.htm");
            break;

         case DERR_NO_CARRIER:
            g.navigate(g_OOBEDir + "error\\pulse.htm");
            break;

         case DERR_REMOTE_DISCONNECT:
            g.navigate(g_OOBEDir + "error\\cnncterr.htm");
            break;

         case DERR_NOANSWER:
            g.navigate(g_OOBEDir + "error\\noanswer.htm");
            break;

         default:
            g.navigate(g_OOBEDir + "error\\hndshake.htm");
            break;
        }
    }

}

<!--REQUIRED FUNCTION NAME -->
function OnServerError(derr)
{
    if (g_IgnoreDialErr)
        return;

    window.external.Hangup();
    g.navigate(g_OOBEDir + "error\\isp2busy.htm");
}

