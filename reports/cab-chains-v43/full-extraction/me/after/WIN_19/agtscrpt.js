
// Constants

var L_PhoneNumberLegit_Text = "\\map=\"one \\pau=100\\ eight hundred R U le jit\"=\"1-800-R U LEGIT\"\\";


var g_strTimeZoneSetting = "";
var g_strRegionSetting = "";
var g_strKeyboardSetting = "";
var g_strLangSetting = " ";

// --------------- Common Scripts/Functions ----------------//

function Agent_AddCommonCommands() {

        g_AgentCharacter.Commands.RemoveAll();

        var L_AddCommonCommands1_Text = "&Close Menu";

        g_AgentCharacter.Commands.Add("CloseMenu", L_AddCommonCommands1_Text);
        
        if (g_bAgentShowSpecialISPCommands) {
        
			var L_AddCommonCommands2_Text = "Tell me &about Internet signup";
			var L_AddCommonCommands3_Text = "&Re-start Internet signup";
			var L_AddCommonCommands4_Text = "&Skip Internet signup";

			try {
				g_AgentCharacter.Commands.Add(kpszISPSpecialCommand1, L_AddCommonCommands2_Text);
				g_AgentCharacter.Commands.Add(kpszISPSpecialCommand2, L_AddCommonCommands3_Text);
				g_AgentCharacter.Commands.Add(kpszISPSpecialCommand3, L_AddCommonCommands4_Text);
			}
			catch (e) {
			}
		}
}

function Agent_AddAssistantanceCommand() {

        var L_AddAssistantanceCommand1_Text = "Tell me who to call for &assistance";

        g_AgentCharacter.Commands.Add("Agent_OnCommand_AboutAssistance", L_AddAssistantanceCommand1_Text);
}


function Agent_DoSpecialISPCommand1() {

	// This handles the ISP special signup command 
	// Tell me about Internet signup
			
	Agent_MoveToElement(document.all("AssistImg"),"BottomCenterWidthExactBottom");
			
	Agent_Play("Explain");
			
	var L_ISPSpecialTellMeAboutInternetSignup1_Text = "You are currently working through the process of signing up for Internet access.";
	Agent_Speak(L_ISPSpecialTellMeAboutInternetSignup1_Text);

	Agent_Play("Confused");
			
	var L_ISPSpecialTellMeAboutInternetSignup2_Text = "If you have any trouble continuing, click me or press F1,";
	Agent_Speak(L_ISPSpecialTellMeAboutInternetSignup2_Text);
			
	Agent_Play("Pleased");
			
	var L_ISPSpecialTellMeAboutInternetSignup3_Text = "And I'll display commands on my menu you can choose to start again or skip to the next section.";
	Agent_Speak(L_ISPSpecialTellMeAboutInternetSignup3_Text);

	Agent_Play("Blink");
	
}

function Agent_DoSpecialISPCommand2() {

	// This handles the ISP special signup command
	// Re-start Internet signup
			
	// call the OOBE function to go back to the isp.htm page
			
	window.parent.GoBack();

}

function Agent_DoSpecialISPCommand3() {

	// This handles the ISP special signup command
	// Skip the Internet signup
			
	window.parent.GoCancel();
			
}

function Agent_EncourageNextButton() {

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_EncourageNextButton1_Text = "Click the Next button. | Just click the Next button! | Please click the Next button. | Click the Next button to move on to the next step.";
        Agent_Speak(L_EncourageNextButton1_Text);
}


function Agent_OnF1() {

        var L_OnF1_Text = "How can I help you? | How can I assist you?";
        Agent_Speak(L_OnF1_Text);
}


function Agent_OnCommand_AboutAssistance() {

        Agent_StopAll();
        Agent_Play("Acknowledge");
        Agent_Play("Read");

        var L_AboutAssistance1_Text = "Contact your computer manufacturer at %s.";
        var re = /%s/i;
        var L_AboutAssistance2_Text = "Contact your computer manufacturer.";

        // NOTE: OEM phone number. This comes from an API
        // exposed by oobeinfo.ini and can be configured by the OEM.

        var strPhoneNumber = window.external.GetSupportPhoneNum();

        if (strPhoneNumber == "")
                Agent_Speak(L_AboutAssistance2_Text);
        else
                Agent_Speak(L_AboutAssistance1_Text.replace(re, strPhoneNumber));

        Agent_Play("ReadReturn");
}



// --------------- Pre-Welcome Page Scripts ----------------//

function Agent_PreWelcome() {

        g_bAgentPreWelcome = true;

        Agent_PreWelcomeScript();
}

function Agent_PreWelcomeScript() {

        Agent_Play("Announce");

        var L_PreWelcomeScript1_Text = "Welcome to Microsoft Windows!";
        Agent_Speak(L_PreWelcomeScript1_Text);

        Agent_Play("Greet");

        var L_PreWelcomeScriptName_Text = "I am %s.";
        var re = /%s/i;

        Agent_Speak(L_PreWelcomeScriptName_Text.replace(re, g_AgentCharacter.Name));

        Agent_Play("Explain");

        var L_PreWelcomeScript2_Text = "I'm available to assist you through this one time process.";

        Agent_Speak(L_PreWelcomeScript2_Text);

        Agent_MoveToElement(document.all("AssistImg"), "Right", kdwAgentMoveSpeed);
        Agent_Play("DoMagic1");

        g_AgentRequestShowAssistSpan = Agent_Play("DoMagic2", true);

        Agent_Play("Pleased");

        var L_PreWelcomeScript3_Text = "If at any time you need my help";
        Agent_Speak(L_PreWelcomeScript3_Text);

        Agent_GestureAtElement(document.all("AssistImg"), "Right");

        var L_PreWelcomeScript4_Text = "Just click the picture of me here or press the F1 key on your keyboard.";
        Agent_Speak(L_PreWelcomeScript4_Text);

        Agent_Play("Wave");

        var L_PreWelcomeScript5_Text = "I'll be right here if you need me.";
        Agent_Speak(L_PreWelcomeScript5_Text);

        g_AgentRequestHideImage = g_AgentCharacter.Hide();
}

// --------------- Welcome Page Scripts ----------------//

function Agent_WelcomeAddCommands() {

        var L_WelcomeAddCommands1_Text = "Tell me what to &do next";
        var L_WelcomeAddCommands2_Text = "Tell me about the progress &bar";
        var L_WelcomeAddCommands3_Text = "Tell me about this &process";
        var L_WelcomeAddCommands4_Text = "Tell me how to &move to the next screen";

        // NOTE NOTE NOTE!!! The command name (i.e. the first parameter)
        // MUST be equal to the name of the function that handles the
        // command.

        g_AgentCharacter.Commands.Add("Agent_OnWelcomeCommand_WhatToDoNext", L_WelcomeAddCommands1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnWelcomeCommand_AboutProgressBar", L_WelcomeAddCommands2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnWelcomeCommand_AboutProcess", L_WelcomeAddCommands3_Text);
        g_AgentCharacter.Commands.Add("Agent_OnWelcomeCommand_AboutMovingPages", L_WelcomeAddCommands4_Text);

        Agent_AddAssistantanceCommand();
}

function Agent_WelcomeIntro() {

        // If we haven't completely finished playing the intro,
        // play it. Otherwise, play the shorter version.

        if (!g_bAgentPreWelcome)
                Agent_PreWelcome();
        else
                return;
}

function Agent_OnWelcomeCommand_WhatToDoNext() {

        Agent_MoveToElement(g.btnNext, "TopCenterWidth");

        Agent_Play("Explain");

        var L_WelcomeWhatToDoNext1_Text = "If you are ready to begin,";
        Agent_Speak(L_WelcomeWhatToDoNext1_Text);

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_WelcomeWhatToDoNext2_Text = "Click the Next button.";
        Agent_Speak(L_WelcomeWhatToDoNext2_Text);

        Agent_Play("Blink");

}

function Agent_OnWelcomeCommand_AboutMovingPages() {

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_AboutMovingPages1_Text = "The buttons that appear here enable you to move from screen to screen.";
        Agent_Speak(L_AboutMovingPages1_Text);

        Agent_Play("Think");

        var L_AboutMovingPages2_Text = "Clicking Next goes to the next screen, while clicking Back which will appear on other screens, goes to the previous screen.";
        Agent_Speak(L_AboutMovingPages2_Text);

        Agent_Play("Explain");

        var L_AboutMovingPages3_Text = "On some screens, you may also see a Skip button, that allows you to skip an entire set of related screens.";
        Agent_Speak(L_AboutMovingPages3_Text);

        Agent_Play("Blink");
}

function Agent_OnWelcomeCommand_AboutProgressBar() {

        Agent_StopAll();
        Agent_Play("Acknowledge");

        var L_AboutProgressBar1_Text = "I'd be happy to tell you about the progress bar.";
        Agent_Speak(L_AboutProgressBar1_Text);

        Agent_GestureAtElement(document.frames("StatusPane").document.all("trItems4"), "Right");

        var L_AboutProgressBar2_Text = "The progress bar shows you where you are in this process.";
        Agent_Speak(L_AboutProgressBar2_Text);

        Agent_Play("LookRight");
        Agent_Play("LookRightReturn");
        Agent_Play("Explain");

        var L_AboutProgressBar3_Text = "As you progress from screen to screen, the section is filled.";
        Agent_Speak(L_AboutProgressBar3_Text);

        Agent_Play("Blink");

        var L_AboutProgressBar4_Text = "Once you are finished, you will proceed to the new Windows Desktop. From there, you can start using your computer.";
        Agent_Speak(L_AboutProgressBar4_Text);

        Agent_Play("Pleased");

        var L_AboutProgressBar5_Text = "It'll be great!";
        Agent_Speak(L_AboutProgressBar5_Text);

}

function Agent_OnWelcomeCommand_AboutProcess() {

		var statPaneDoc = document.frames("StatusPane").document;

        Agent_StopAll();
        Agent_Play("Pleased");

        var L_AboutProcess1_Text = "I'm glad you asked.|It would be a pleasure.|Okay!|I'd be happy to explain it to you.";
        Agent_Speak(L_AboutProcess1_Text);

        Agent_Play("Explain");

        var L_AboutProcess2_Text = "What you see behind me is the first of a series of screens designed to help you set up your computer.";
        Agent_Speak(L_AboutProcess2_Text);

        Agent_Play("Blink");

        var L_AboutProcess3_Text = "This involves both some necessary and optional actions on your part.";
        Agent_Speak(L_AboutProcess3_Text);

        Agent_Play("Blink");

        var L_AboutProcess4_Text = "You see, while it's true that Windows has been installed on this computer,";
        Agent_Speak(L_AboutProcess4_Text);

        Agent_Play("Explain");

        var L_AboutProcess5_Text = "You'll want to make sure that everything is set up the way it should be for you.";
        Agent_Speak(L_AboutProcess5_Text);

        Agent_Play("Blink");

        var L_AboutProcess12_Text = "In the next few screens after this one, we'll check to make sure that your hardware is working properly.";
        Agent_Speak(L_AboutProcess12_Text);

        Agent_Play("Blink");

        var L_AboutProcess15_Text = "After that, you need to read the license agreement and agree to abide by it if you want to use Windows.";
        Agent_Speak(L_AboutProcess15_Text);


		if (window.external.ProductID.get_PID().length == 0) {
			
			Agent_Play("Alert");

			var L_AboutProcess16_Text = "In this section, you will also enter the product key number for your copy of Windows.";
			Agent_Speak(L_AboutProcess16_Text);

		}
		
        Agent_Play("Blink");

        var L_AboutProcess18_Text = "Next, you can register your computer and your copy of Microsoft Windows.";
        Agent_Speak(L_AboutProcess18_Text);

        Agent_Play("Explain");

        var L_AboutProcess19_Text = "It's easy, and registering Windows makes all sorts of great benefits available to you.";
        Agent_Speak(L_AboutProcess19_Text);

        Agent_Play("Pleased");

        var L_AboutProcess25_Text = "Then you will be finished!";
        Agent_Speak(L_AboutProcess25_Text);

        Agent_Play("RestPose");

        var L_AboutProcess26_Text = "And you can go to the new Windows Desktop.";
        Agent_Speak(L_AboutProcess26_Text);

        Agent_Play("Blink");

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_AboutProcess27_Text = "Now, if you think you're ready to move on, move the mouse pointer onto the Next button, and click it with your mouse.";
        Agent_Speak(L_AboutProcess27_Text);

        Agent_Play("Blink");

}

// ---------------Time Zone Page (timezone.htm) Scripts -----------//

function Agent_TimeZoneAddCommands() {

        var L_TimeZoneMenuCommand1_Text = "Tell me what to do &next";
        var L_TimeZoneMenuCommand2_Text = "Tell me how to select my time &zone";
        var L_TimeZoneMenuCommand4_Text = "Tell me about this &screen";
        var L_TimeZoneMenuCommand5_Text = "Tell me how to &move to the next screen";

        // NOTE NOTE NOTE!!! The command name (i.e. the first parameter)
        // MUST be equal to the name of the function that handles the
        // command.

        g_AgentCharacter.Commands.Add("Agent_OnTimeZoneMenuCommand1", L_TimeZoneMenuCommand1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnTimeZoneMenuCommand2", L_TimeZoneMenuCommand2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnTimeZoneMenuCommand4", L_TimeZoneMenuCommand4_Text);
        g_AgentCharacter.Commands.Add("Agent_OnTimeZoneMenuCommand5", L_TimeZoneMenuCommand5_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_OnTimeZonePreDisplayMenu() {

        if (g.document.all("daylight").disabled) {

                try {
                        g_AgentCharacter.Commands.Remove("Agent_OnTimeZoneMenuCommand3");
                }
                catch (e) {
                }

        }

        else {

                var L_TimeZoneMenuCommand3_Text = "Tell me about &daylight savings time";

                try {
                        g_AgentCharacter.Commands.Insert("Agent_OnTimeZoneMenuCommand3","Agent_OnTimeZoneMenuCommand4",true,L_TimeZoneMenuCommand3_Text);
                }
                catch (e) {
                }

        }

}

function Agent_TimeZoneIntro() {

       var elem = g.document.all("selTimeZone");
       g_strTimeZoneSetting = elem.options(elem.selectedIndex).text;

}

function Agent_OnTimeZoneMenuCommand1() {

        // What to do next

        var curX;
        var curY;

        curX = g_AgentCharacter.Left;
        curY = g_AgentCharacter.Top;

        switch (g_strAgentLastFocusID) {

                case "selTimeZone":

                        Agent_GestureAtElement(g.document.all(g_strAgentLastFocusID), "Left");

                        var L_ExplainTimeZoneSelection1_Text = "Review your current time zone selection here.";
                        Agent_Speak(L_ExplainTimeZoneSelection1_Text);

						var elem = g.document.all("daylight");
				        
				        if (!elem.disabled) {
						
							Agent_Play("Explain");

							var L_ExplainTimeZoneSelection2_Text = "If you are satisfied with this setting,";
							Agent_Speak(L_ExplainTimeZoneSelection2_Text);

							Agent_Play("RestPose");

							Agent_MoveToElement(elem, "Left",0);

							var L_ExplainDaylightOption1_Text = "Consider the daylight saving time option.";
							Agent_Speak(L_ExplainDaylightOption1_Text);

							Agent_GestureAtElement(elem, "Left");

							var L_ExplainDaylightOption2_Text = "If you live in an area that uses daylight savings time, check this option.";
							Agent_Speak(L_ExplainDaylightOption2_Text);

							Agent_Play("Explain");

							var L_ExplainDaylightOption3_Text = "And Windows will automatically adjust your computer's clock.";
							Agent_Speak(L_ExplainDaylightOption3_Text);

							Agent_Play("Blink");

                        }
                        
                        break;

                case "daylight":

                        Agent_GestureAtElement(g.document.all(g_strAgentLastFocusID), "Left");

                        var L_ConfirmDaylightOption1_Text = "Review the current Daylight savings time setting.";
                        Agent_Speak(L_ConfirmDaylightOption1_Text);

                        Agent_Play("Explain");

                        var L_ConfirmDaylightOption2_Text = "The option should be checked if you live in an area that uses daylight savings time.";
                        Agent_Speak(L_ConfirmDaylightOption2_Text);

                        Agent_Play("Blink");

                        break;

        }

        Agent_Play("Explain");

        var L_ExplainWhatToDoNext1_Text = "Once you are satisfied with your settings on this screen,";
        Agent_Speak(L_ExplainWhatToDoNext1_Text);

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_ExplainWhatToDoNext2_Text = "Click the Next button to go on.";
        Agent_Speak(L_ExplainWhatToDoNext2_Text);

        Agent_MoveTo(curX, curY, kdwAgentMoveSpeed);

        Agent_Play("Blink");

}

function Agent_OnTimeZoneMenuCommand2() {

        // How to select time zone

        Agent_GestureAtElement(g.document.all("selTimeZone"),"Left");

        var L_TellUserHowToSelectTimeZone1_Text = "To select a time zone in the list, click your selection.";
        Agent_Speak(L_TellUserHowToSelectTimeZone1_Text);

        Agent_Play("Think");

        var L_TellUserHowToSelectTimeZone2_Text = "You can also use the Tab key to move to the list box and use the Up Arrow and Down Arrow keys to scroll through the list.";
        Agent_Speak(L_TellUserHowToSelectTimeZone2_Text);

        Agent_Play("Blink");

}

function Agent_OnTimeZoneMenuCommand3() {

        // About adjusting daylight savings time option

        var elem = g.document.all("daylight");

        Agent_MoveToElement(elem,"Left");

        Agent_Play("Explain");

        var L_TellUserAboutDaylightOption1_Text = "In some time zones, clocks are set ahead and back during certain times of the year to adjust for the differences in the amount of daylight.";
        Agent_Speak(L_TellUserAboutDaylightOption1_Text);

        Agent_GestureAtElement(elem,"Left");

        var L_TellUserAboutDaylightOption2_Text = "Check this option if you want Windows to automatically adjust your computer's clock when this occurs.";
        Agent_Speak(L_TellUserAboutDaylightOption2_Text);

        Agent_Play("Blink");

}

function Agent_OnTimeZoneMenuCommand5() {

        // How to move to next screen

        Agent_Play("Explain");

        var L_TimeZoneHowToMoveOn1_Text = "If you are satisfied with your selections on this screen,";
        Agent_Speak(L_TimeZoneHowToMoveOn1_Text);

        Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

        var L_TimeZoneHowToMoveOn2_Text = "Click the Next button to go on.";
        Agent_Speak(L_TimeZoneHowToMoveOn2_Text);

        Agent_Play("Blink");

}

function Agent_OnTimeZoneMenuCommand4() {

        Agent_MoveToElement(g.document.all("selTimeZone"),"Left");

        Agent_Play("Explain");

        var L_AboutTimeZone1_Text = "On this screen, you can select the time zone where you live.";
        Agent_Speak(L_AboutTimeZone1_Text);

        Agent_Play("RestPose");

        var L_AboutTimeZone2_Text = "This will ensure that your computer's time settings are correct.";
        Agent_Speak(L_AboutTimeZone2_Text);

        Agent_MoveToElement(g.document.all("selTimeZone"),"Left",0);

        // check to see if the daylight savings time checkbox is enabled
        // to determine whether the character should talk about it

        if (!g.document.all("daylight").disabled) {

                Agent_Play("Think");

                var L_AboutTimeZone3_Text = "If you live in an area that uses daylight savings time,";
                Agent_Speak(L_AboutTimeZone3_Text);

                Agent_Play("RestPose");

                var elem = g.document.all("daylight");

                Agent_MoveToElement(elem,"Left",0);

                Agent_GestureAtElement(elem,"Left");

                var L_AboutTimeZone4_Text = "Be sure to check the option to have Windows automatically adjust your clock.";
                Agent_Speak(L_AboutTimeZone4_Text);

        }

        Agent_Play("Blink");

        Agent_MoveToElement(document.all("AssistImg"),"BottomCenterWidthExactBottom");

}


function Agent_OnTimeZoneElementClick(elem) {

        switch (elem.id) {

                case "selTimeZone":

                        var elemTemp = g.document.all("selTimeZone");
                        var newTimeZoneSetting = elemTemp.options(elemTemp.selectedIndex).text;

                        if (newTimeZoneSetting != g_strTimeZoneSetting) {

                                Agent_StopAll();

                                Agent_Play("Acknowledge");

                                Agent_GestureAtElement(elem, "Left");

                                var L_NewTimeZoneSelected1_Text = "I see that you changed your time zone setting.|You selected a new time zone.|You changed your time zone setting.";
                                Agent_Speak(L_NewTimeZoneSelected1_Text);

                                Agent_Play("Blink");

                                g_strTimeZoneSetting = newTimeZoneSetting;

                        }
                        else
                                return;

                        elemTemp = g.document.all("daylight");

                        if (!elemTemp.disabled) {

                                Agent_MoveToElement(elemTemp,"Left",0);

                                Agent_GestureAtElement(elemTemp,"Left");

                                var L_OnTimeZoneElementClick1_Text = "Make sure you also consider the daylight savings time setting.|Now review the daylight savings time setting.";
                                Agent_Speak(L_OnTimeZoneElementClick1_Text);

                                Agent_Play("Blink");

                        }

                        break;

                case "daylight":

                        Agent_StopAll();

                        Agent_Play("Acknowledge");

                        Agent_MoveToElement(elem, "Left");

                        if (elem.checked) {

                                Agent_GestureAtElement(elem, "Left");

                                var L_TimeZoneCheckedDaylightOption1_Text = "You have selected to have Windows automatically adjust your computer's clock for daylight savings time.";
                                Agent_Speak(L_TimeZoneCheckedDaylightOption1_Text);

                        }

                        else {

                                Agent_GestureAtElement(elem, "Left");

                                var L_TimeZoneNotCheckedDaylightOption1_Text = "You have selected not to have Windows automatically adjust your computer's clock for daylight savings time.";
                                Agent_Speak(L_TimeZoneNotCheckedDaylightOption1_Text);

                                Agent_Play("Blink");

                        }

                        Agent_Play("Explain");

                        var L_TellUserAboutTimeZoneNextBtn1_Text = "If you are satisfied with your settings on this screen,";
                        Agent_Speak(L_TellUserAboutTimeZoneNextBtn1_Text);

                        Agent_Play("Suggest");

                        var L_TellUserAboutTimeZoneNextBtn2_Text = "Click the Next button to go on.";
                        Agent_Speak(L_TellUserAboutTimeZoneNextBtn2_Text);

                        Agent_Play("Blink");

                        break;

        }

}


// --------------- BadPID Page (badpkey.htm) Scripts -------------//

function Agent_BadPIDAddCommands() {

        var L_BadPIDMenuCommand1_Text = "Tell me what to do &next";
        var L_BadPIDMenuCommand2_Text = "Tell me how to &re-enter my product key ID";
        var L_BadPIDMenuCommand3_Text = "Tell me what to do if I &don't know my product key";
        var L_BadPIDMenuCommand4_Text = "Tell me what to do if my product key is not &working";
        var L_BadPIDMenuCommand5_Text = "Tell me about this &screen";
        var L_BadPIDMenuCommand6_Text = "Tell me how to &move to the next screen";

        // NOTE NOTE NOTE!!! The command name (i.e. the first parameter)
        // MUST be equal to the name of the function that handles the
        // command.

        g_AgentCharacter.Commands.Add("Agent_OnBadPIDWhatToDoNext", L_BadPIDMenuCommand1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnBadPIDHowToReenterPID", L_BadPIDMenuCommand2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnBadPIDIfDontKnowPID", L_BadPIDMenuCommand3_Text);
        g_AgentCharacter.Commands.Add("Agent_OnBadPIDIfPIDNotWorking", L_BadPIDMenuCommand4_Text);
        g_AgentCharacter.Commands.Add("Agent_OnBadPIDAboutThisScreen", L_BadPIDMenuCommand5_Text);
        g_AgentCharacter.Commands.Add("Agent_OnBadPIDHowToMoveOn", L_BadPIDMenuCommand6_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_BadPIDIntro() {

}

function Agent_OnBadPIDWhatToDoNext() {

	Agent_GestureAtElement(g.btnBack, "TopCenterWidth");

    var L_ReEnterPIDOption1_Text = "Click the Back button to return to the previous screen where you can re-enter your product key.";
    Agent_Speak(L_ReEnterPIDOption1_Text);

    Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

    var L_ReEnterPIDOption2_Text = "Or, click the Shutdown if you want to complete your installation at a later time.";
    Agent_Speak(L_ReEnterPIDOption2_Text);

    Agent_Play("Blink");
    
}

function Agent_OnBadPIDHowToReenterPID() {

    Agent_GestureAtElement(g.btnBack, "TopCenterWidth");

    var L_OnBadPIDHowToReEnterPID1_Text = "Just click the Back button to return to the previous screen where you will be able to re-enter your product key.";
    Agent_Speak(L_OnBadPIDHowToReEnterPID1_Text);

    Agent_Play("Blink");

}

function Agent_OnBadPIDIfDontKnowPID() {

    Agent_Play("Decline");

    var L_UserDoesntKnowProductKey1_Text = "If you don't know your product key,";
    Agent_Speak(L_UserDoesntKnowProductKey1_Text);

    Agent_Play("Suggest");

    var L_UserDoesntKnowProductKey2_Text = "Try checking the Windows \"Getting Started\" guide, or the CD cover, for the 25 character product key.";
    Agent_Speak(L_UserDoesntKnowProductKey2_Text);

    
    var L_UserDoesntKnowProductKey3_Text = "Once you find it, click the Back button to return to the previous screen where you will be able to re-enter your product key.";
    Agent_Speak(L_UserDoesntKnowProductKey3_Text);

    Agent_Play("Uncertain");

    var L_UserDoesntKnowProductKey6_Text = "If you cannot locate your product key,";
    Agent_Speak(L_UserDoesntKnowProductKey6_Text);

    Agent_Play("Think");

    var L_UserDoesntKnowProductKey7_Text = "Or you already have tried to enter one several times without success,";
    Agent_Speak(L_UserDoesntKnowProductKey7_Text);

    Agent_Play("Suggest");

    var L_UserDoesntKnowProductKey8_Text = "Call %s if you are in the U.S. or Canada.";
    var re = /%s/i;

    Agent_Speak(L_UserDoesntKnowProductKey8_Text.replace(re, L_PhoneNumberLegit_Text));

	var L_UserDoesntKnowProductKey9_Text = "In all other countries, contact your local Microsoft subsidiary."; 
    Agent_Speak(L_UserDoesntKnowProductKey9_Text);
    
    Agent_Play("Blink");

}

function Agent_OnBadPIDIfPIDNotWorking() {

        Agent_Play("Uncertain");

        var L_AdviseWhenProductKeyNotWorking1_Text = "If your product key is not working,";
        Agent_Speak(L_AdviseWhenProductKeyNotWorking1_Text);

        Agent_Play("Suggest");

        var L_AdviseWhenProductKeyNotWorking2_Text = "Call %s, or your local Microsoft subsidiary office.";
        var re = /%s/i;

        Agent_Speak(L_AdviseWhenProductKeyNotWorking2_Text.replace(re, L_PhoneNumberLegit_Text));

        Agent_Play("Blink");

}

function Agent_OnBadPIDAboutThisScreen() {

        Agent_Play("Decline");

        var L_BadPIDIntro1_Text = "The product key that you entered on the previous screen does not appear to be correct.";
        Agent_Speak(L_BadPIDIntro1_Text);

        Agent_Play("Confused");

        var L_BadPIDIntro2_Text = "You may have mistyped it.";
        Agent_Speak(L_BadPIDIntro2_Text);

        Agent_Play("Alert");

        var L_BadPIDIntro3_Text = "You must enter a legal product key before you can begin using Windows.";
        Agent_Speak(L_BadPIDIntro3_Text);

        Agent_Play("Explain");

        var L_BadPIDIntro4_Text = "You can choose to return to the previous screen and try re-entering your product key.";
        Agent_Speak(L_BadPIDIntro4_Text);

        Agent_Play("RestPose");

        var L_BadPIDIntro5_Text = "Or, if you prefer, you can shut down Windows and try installing at a later time.";
        Agent_Speak(L_BadPIDIntro5_Text);

        Agent_Play("Blink");
        Agent_Play("Think");

        var L_BadPIDIntro6_Text = "If you have already tried to re-enter your product key several times,";
        Agent_Speak(L_BadPIDIntro6_Text);

        Agent_Play("Sad");

        var L_BadPIDIntro7_Text = "You may not have a legal key.";
        Agent_Speak(L_BadPIDIntro7_Text);

        Agent_Play("Suggest");

        var L_BadPIDIntro8_Text = "For further information, you can call %s, or your local Microsoft subsidiary office.";
        var re = /%s/i;

        Agent_Speak(L_BadPIDIntro8_Text.replace(re, L_PhoneNumberLegit_Text));

        Agent_Play("Blink");

}

function Agent_OnBadPIDHowToMoveOn() {

	var L_BadPIDHowToMoveOn1_Text = "If you want to return to the previous page and re-enter your product key,";
    Agent_Speak(L_BadPIDHowToMoveOn1_Text);

    Agent_GestureAtElement(g.btnBack, "TopCenterWidth");

    var L_BadPIDHowToMoveOn2_Text = "Just click the Back button.";
    Agent_Speak(L_BadPIDHowToMoveOn2_Text);

    Agent_Play("Blink");

    var L_BadPIDHowToMoveOn3_Text = "If you want to shut down Windows and try completing your installation later,";
    Agent_Speak(L_BadPIDHowToMoveOn3_Text);

    Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

    var L_BadPIDHowToMoveOn4_Text = "Just click the Shutdown button.";
    Agent_Speak(L_BadPIDHowToMoveOn4_Text);

    Agent_Play("Blink");
    
}

// --------------- ISP Page (isp.htm) Scripts ----------------//

function Agent_ISPAddCommands() {

        var L_ISPMenuCommand1_Text = "Tell me what to do &next";
        var L_ISPMenuCommand2_Text = "Tell me about this &screen";
        var L_ISPMenuCommand3_Text = "Tell me how to &move to the next screen";

        // NOTE NOTE NOTE!!! The command name (i.e. the first parameter)
        // MUST be equal to the name of the function that handles the
        // command.

        g_AgentCharacter.Commands.Add("Agent_OnISPWhatToDoNext", L_ISPMenuCommand1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnISPAboutThisScreen", L_ISPMenuCommand2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnISPHowToMoveToNextScreen", L_ISPMenuCommand3_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_ISPIntro() {

}

function Agent_OnISPWhatToDoNext() {

        var L_ISPOptionSelected_Text = "If this is correct, just click the Next button to go on.";

        if (g.document.all("radioGetNewISP").checked) {

                Agent_GestureAtElement(g.document.all("radioGetNewISP"), "Left");

                var L_NewISP1_Text = "Your option is currently set to setup a new account with this Internet Service Provider.";
                Agent_Speak(L_NewISP1_Text);

                Agent_Play("Explain");

                Agent_Speak(L_ISPOptionSelected_Text);

                Agent_Play("Blink");
        }

        else if (g.document.all("radioMigrateISP").checked) {

                Agent_GestureAtElement(g.document.all("radioMigrateISP"), "Left");

                var L_MigrateISP1_Text = "Your option is currently set to use an existing Internet account you already have.";
                Agent_Speak(L_MigrateISP1_Text);

                Agent_Play("Explain");

                Agent_Speak(L_ISPOptionSelected_Text);

                Agent_Play("Blink");

        }

        else if (g.document.all("radioSelectICS").checked) {

                Agent_GestureAtElement(g.document.all("radioSelectICS"), "Left");

                var L_HomeNetISP1_Text = "Your option is currently set to connect to the Internet using the shared Internet connection on your Home network.";
                Agent_Speak(L_HomeNetISP1_Text);

                Agent_Play("Explain");

                Agent_Speak(L_ISPOptionSelected_Text);

                Agent_Play("Blink");

        }

        else if (g.document.all("radioSkip").checked) {

                Agent_GestureAtElement(g.document.all("radioSkip"), "Left");

                var L_SkipISP1_Text = "Your option is currently set to continue without setting up an Internet connection at this time.";
                Agent_Speak(L_SkipISP1_Text);

                Agent_Play("Explain");

                Agent_Speak(L_ISPOptionSelected_Text);

                Agent_Play("Blink");

        }

        else {

                Agent_Play("Explain");

                var L_ChooseISPOption1_Text = "You need to choose your Internet access option.";
                Agent_Speak(L_ChooseISPOption1_Text);

                Agent_GestureAtElement(g.document.all("radioGetNewISP"), "Left");

                var L_ChooseISPOption2_Text = "Click this option if you'd like to setup a new account with this Internet Service Provider.";
                Agent_Speak(L_ChooseISPOption2_Text);

                var elem = g.document.all("radioMigrateISP");

                Agent_MoveToElement(elem, "Left");

                Agent_Play("Explain");

                var L_ExistingISPOption1_Text = "However, if you'd like to use an existing Internet account on this computer,";
                Agent_Speak(L_ExistingISPOption1_Text);

                Agent_GestureAtElement(elem, "Left");

                var L_ExistingISPOption2_Text = "Click this option.";
                Agent_Speak(L_ExistingISPOption2_Text);

                Agent_MoveToElement(g.btnSkip, "TopCenterWidth");

                Agent_Play("Decline");

                var L_NoISPOption1_Text = "Or, if you don't wish to have Internet access,";
                Agent_Speak(L_NoISPOption1_Text);

                Agent_GestureAtElement(g.btnSkip, "TopCenterWidth");

                var L_NoISPOption2_Text = "Click the Skip button to go on.";
                Agent_Speak(L_NoISPOption2_Text);

                Agent_Play("Blink");

        }

}


function Agent_OnISPAboutThisScreen() {

        Agent_Play("Explain");

        var L_ISPIntro1_Text = "On this screen you can select how you want to access the Internet.";
        Agent_Speak(L_ISPIntro1_Text);

        Agent_GestureAtElement(g.document.all("radioGetNewISP"), "Left");

        var L_ISPIntro2_Text = "You can sign up for a new account with this Internet Service Provider,";
        Agent_Speak(L_ISPIntro2_Text);

        Agent_Play("Explain");

        var L_ISPIntro3_Text = "Or use an existing account you already have.";
        Agent_Speak(L_ISPIntro3_Text);

        Agent_Play("Think");

        var L_ISPIntro4_Text = "You can also choose to continue without setting up an Internet connection at this time.";
        Agent_Speak(L_ISPIntro4_Text);

        Agent_Play("Blink");

}

function Agent_OnISPHowToMoveToNextScreen() {

        // Check to see if any of the radio buttons are checked

        if ((g.document.all("radioGetNewISP").checked) || (g.document.all("radioMigrateISP").checked ) || (g.document.all("radioSelectICS").checked ) || (g.document.all("radioSkip").checked ) ) {

                Agent_Play("Explain");

                var L_ISPHowToMoveToNextScreen1_Text = "To move to the next screen,";
                Agent_Speak(L_ISPHowToMoveToNextScreen1_Text);

                Agent_GestureAtElement(g.document.all("radioGetNewISP"), "Left");

                var L_ISPHowToMoveToNextScreen2_Text = "Review your connection option here.";
                Agent_Speak(L_ISPHowToMoveToNextScreen2_Text);

                Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

                var L_ISPHowToMoveToNextScreen3_Text = "Then click the Next button.";
                Agent_Speak(L_ISPHowToMoveToNextScreen3_Text);

                Agent_Play("Blink");
        }

        else {

                Agent_Play("Think");

                var L_NeedToChooseISPOption1_Text = "Before you move to the next screen,";
                Agent_Speak(L_NeedToChooseISPOption1_Text);

                Agent_MoveToElement(g.document.all("radioGetNewISP"),"Left");

                Agent_Play("Explain");

                var L_NeedToChooseISPOption2_Text = "Choose your Internet access option.";
                Agent_Speak(L_NeedToChooseISPOption2_Text);

                Agent_Play("Pleased");

                var L_NeedToChooseISPOption3_Text = "Then you can click the Next button to go on.";
                Agent_Speak(L_NeedToChooseISPOption3_Text);

                Agent_Play("Blink");
                Agent_Play("Think");

                var L_NeedToChooseISPOption4_Text = "Or, you can go back to the previous screen by clicking  the Back button.";
                Agent_Speak(L_NeedToChooseISPOption4_Text);

                Agent_Play("Blink");

        }
}

function Agent_OnISPElementClick(elem) {

        Agent_StopAll();

        Agent_MoveToElement(elem, "Left");

        var L_ISPHowToGoOn1_Text = "Now just click the Next button to go on.";

        if (elem.id == "radioGetNewISP") {

                Agent_Play("Pleased");

                var L_ClickedNewISPOption1_Text = "You have chosen to setup an new account with this Internet Service Provider.";
                Agent_Speak(L_ClickedNewISPOption1_Text);

                Agent_Play("Explain");

                Agent_Speak(L_ISPHowToGoOn1_Text);

                Agent_Play("Blink");

        }
        else if (elem.id == "radioMigrateISP") {

                Agent_Play("Pleased");

                var L_ClickedExistingISPOption1_Text = "You have decided to use an existing Internet account.";
                Agent_Speak(L_ClickedExistingISPOption1_Text);

                Agent_Play("Explain");

                Agent_Speak(L_ISPHowToGoOn1_Text);

                Agent_Play("Blink");

        }

        else if (elem.id == "radioSelectICS") {

                Agent_Play("Pleased");

                var L_ClickedExistingISPOption2_Text = "You have decided to connect to the Internet using your shared Internet connection on your Home network.";
                Agent_Speak(L_ClickedExistingISPOption2_Text);

                Agent_Play("Explain");

                Agent_Speak(L_ISPHowToGoOn1_Text);

                Agent_Play("Blink");

        }

        else if (elem.id == "radioSkip") {

                Agent_Play("RestPose");

                var L_ClickedExistingISPOption3_Text = "You have chosen not to setup an Internet connection at this time.";
                Agent_Speak(L_ClickedExistingISPOption3_Text);

                Agent_Play("Explain");

                Agent_Speak(L_ISPHowToGoOn1_Text);

                Agent_Play("Blink");

        }


}

// --------------------- ICS Page (ics.htm) Scripts ------------------------//

function Agent_ICSAddCommands() {

	var L_ICSAddCommands1_Text = "Tell me what to do &next";
	var L_ICSAddCommands2_Text = "Tell me about this &screen";
	var L_ICSAddCommands3_Text = "Tell me how to &move to the next screen";
	
	g_AgentCharacter.Commands.Add("Agent_ICSCommand_WhatToDoNext", L_ICSAddCommands1_Text);	
	g_AgentCharacter.Commands.Add("Agent_ICSCommand_AboutThisStep", L_ICSAddCommands2_Text);
	g_AgentCharacter.Commands.Add("Agent_ICSCommand_HowToMoveOn", L_ICSAddCommands3_Text);

	Agent_AddAssistantanceCommand();

}

function Agent_ICSIntro() {

}
	
function Agent_ICSCommand_WhatToDoNext() {
		
	Agent_Play("Explain");
	
	var L_ICSWhatToDoNext1_Text = "To register,";
	Agent_Speak(L_ICSWhatToDoNext1_Text);
	
	Agent_GestureAtElement(g.document.all("radio_ChooseIcs"), "Left");
	
	var L_ICSWhatToDoNext2_Text = "Choose whether you'd like to use your shared Internet connection,";
	Agent_Speak(L_ICSWhatToDoNext2_Text);
	
	Agent_MoveToElement(g.document.all("radio_ChooseModem"), "Left", 0);
	Agent_GestureAtElement(g.document.all(""), "Left");
	
	var L_ICSWhatToDoNext3_Text = "Or your computer's modem.";
	Agent_Speak(L_ICSWhatToDoNext3_Text);
	
	Agent_Play("Blink");
	
	Agent_GestureAtElement(g.btnNext, "TopCenterWidth");
			
	var L_ICSWhatToDoNext4_Text = "Then click the Next button.";
	Agent_Speak(L_ICSWhatToDoNext4_Text);
				
	Agent_Play("Blink");
			
}

function Agent_ICSCommand_AboutThisStep() {

	Agent_Play("Pleased");

	var L_ICSAboutThisStep1_Text = "Your computer appears to be connected to a home network that has a shared Internet connection.";
	Agent_Speak(L_ICSAboutThisStep1_Text);
	
	Agent_Play("Explain");
	
	var L_ICSAboutThisStep2_Text = "On this screen, you can choose whether to use the shared connection or your computer's modem to register.";
	Agent_Speak(L_ICSAboutThisStep2_Text);

	Agent_Play("Blink");
	
}

function Agent_ICSCommand_HowToMoveOn() {

	Agent_GestureAtElement(g.document.all("radio_ChooseIcs"), "Left");
	
	var L_ICSHowToMoveOn1_Text = "When you have confirmed your choice here,";
	Agent_Speak(L_ICSHowToMoveOn1_Text);		
			
	Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

	var L_ICSHowToMoveOn2_Text = "Click the Next button to continue.";
	Agent_Speak(L_ICSHowToMoveOn2_Text);		
			
	Agent_Play("Blink");
	
}

function Agent_OnICSElementClick(elem) {

	Agent_StopAll();
	
	Agent_Play("Acknowledge");
	
	Agent_GestureAtElement(elem, "Left");

    switch (elem.id) {

		case "radio_ChooseIcs":

			var L_OnICSChooseICSOption1_Text = "You have chosen to use your shared Internet connection on your home network.";             
			Agent_Speak(L_OnICSChooseICSOption1_Text);
					
			break;
					
		case "radio_ChooseModem":
				
			var L_OnICSChooseModemOption1_Text = "You have chosen to use your modem.";             
			Agent_Speak(L_OnICSChooseModemOption1_Text);
				
			break; 

	}

	Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

	var L_OnICSChooseOption1_Text = "Now click the Next button to continue.";
	Agent_Speak(L_OnICSChooseOption1_Text);	
	
	Agent_Play("Blink");
	
}

// --------------- Keybd Page (keybd.htm) Scripts ----------------//

function Agent_KeybdAddCommands() {

        var L_KeybdMenuCommand1_Text = "Tell me what to do &next";
        var L_KeybdMenuCommand2_Text = "Tell me how to change the &region setting";
        var L_KeybdMenuCommand3_Text = "Tell me how to change the &language setting";
        var L_KeybdMenuCommand4_Text = "Tell me how to change the &keyboard setting";
        var L_KeybdMenuCommand5_Text = "Tell me about this &screen";
        var L_KeybdMenuCommand6_Text = "Tell me how to &move to the next screen";

        // NOTE NOTE NOTE!!! The command name (i.e. the first parameter)
        // MUST be equal to the name of the function that handles the
        // command.

        g_AgentCharacter.Commands.Add("Agent_OnKeybdMenuWhatToDoNext", L_KeybdMenuCommand1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnKeybdMenuHowToChangeRegion", L_KeybdMenuCommand2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnKeybdMenuHowToChangeLanguage", L_KeybdMenuCommand3_Text);
        g_AgentCharacter.Commands.Add("Agent_OnKeybdMenuHowToChangeKeyboard", L_KeybdMenuCommand4_Text);
        g_AgentCharacter.Commands.Add("Agent_OnKeybdMenuAboutThisScreen", L_KeybdMenuCommand5_Text);
        g_AgentCharacter.Commands.Add("Agent_OnKeybdMenuHowToMoveToNextScreen", L_KeybdMenuCommand6_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_KeybdIntro() {

        var elem = g.document.all("selRegion");
        g_strRegionSetting = elem.options(elem.selectedIndex).text;
		
        elem = g.document.all("selKeyboard");
        g_strKeyboardSetting = elem.options(elem.selectedIndex).text;

        elem = g.document.all("selLang");
        g_strLangSetting = elem.options(elem.selectedIndex).text;

}

function Agent_OnKeybdMenuWhatToDoNext() {

        switch (g_strAgentLastFocusID) {

                case "selRegion":

                        var elem = g.document.all("selRegion");

                        Agent_MoveToElement(elem, "Left");
                        Agent_GestureAtElement(elem, "Left");

                        var L_SelectRegionSetting1_Text = "Select the region nearest to where you live.";
                        Agent_Speak(L_SelectRegionSetting1_Text);

                        Agent_Play("Blink");

                        break;

                case "selKeyboard":

                        var elem = g.document.all("selKeyboard");

                        Agent_MoveToElement(elem, "Left");
                        Agent_GestureAtElement(elem, "Left");

                        var L_SelectKeybdSetting1_Text = "Select the setting that matches your keyboard preference.";
                        Agent_Speak(L_SelectKeybdSetting1_Text);

                        Agent_Play("Blink");

                        break;

                case "selLang":

                        var elem = g.document.all("selLang");

                        Agent_MoveToElement(elem, "Left");
                        Agent_GestureAtElement(elem, "Left");

                        var L_SelectLanguageSetting1_Text = "Select the setting that matches your language preference.";
                        Agent_Speak(L_SelectLanguageSetting1_Text);

                        Agent_Play("Blink");

                        break;

        }

        Agent_Play("Explain");

        var L_KeybdHowToGoOn1_Text = "Then, if you want to change one of the other settings on this page,";
        Agent_Speak(L_KeybdHowToGoOn1_Text);

        Agent_Play("RestPose");

        var L_KeybdHowToGoOn2_Text = "Just click it or use the Tab key to move there.";
        Agent_Speak(L_KeybdHowToGoOn2_Text);

        Agent_Play("Blink");
        Agent_Play("Think");

        var L_KeybdHowToGoOn3_Text = "Once you are satisfied with your current region, language, and keyboard settings,";
        Agent_Speak(L_KeybdHowToGoOn3_Text);

        Agent_Play("Explain");

        var L_KeybdHowToGoOn4_Text = "Click the Next button to go on to the next screen.";
        Agent_Speak(L_KeybdHowToGoOn4_Text);

        Agent_Play("Blink");

}

function Agent_OnKeybdMenuHowToChangeRegion() {

        var elem = g.document.all("selRegion")

        Agent_MoveToElement(elem, "Left");

        var L_HowToChangeRegionSetting1_Text = "To change your region setting,";
        Agent_Speak(L_HowToChangeRegionSetting1_Text);

        Agent_GestureAtElement(elem, "Left");

        var L_HowToChangeRegionSetting2_Text = "Click your selection in this list.";
        Agent_Speak(L_HowToChangeRegionSetting2_Text);

        if (g_strAgentLastFocusID != elem.id) {

                Agent_Play("Think");

                var L_HowToChangeRegionSetting3_Text = "Or, you can use the Tab key to move here,";
                Agent_Speak(L_HowToChangeRegionSetting3_Text);

                Agent_Play("Explain");

                var L_HowToChangeRegionSetting4_Text = "Then use the arrow keys to make your selection.";
                Agent_Speak(L_HowToChangeRegionSetting4_Text);

        }

        else {

                Agent_Play("Explain");

                var L_HowToChangeRegionSetting5_Text = "You can also use the arrow keys to make your selection.";
                Agent_Speak(L_HowToChangeRegionSetting5_Text);

        }

        Agent_Play("Blink");

}

function Agent_OnKeybdMenuHowToChangeLanguage() {

        var elem = g.document.all("selLang")

        Agent_MoveToElement(elem, "Left");

        var L_HowToChangeLanguageSetting1_Text = "To change your language setting,";
        Agent_Speak(L_HowToChangeLanguageSetting1_Text);

        Agent_GestureAtElement(elem, "Left");

        var L_HowToChangeLanguageSetting2_Text = "Click your selection in this list.";
        Agent_Speak(L_HowToChangeLanguageSetting2_Text);

        if (g_strAgentLastFocusID != elem.id) {

                Agent_Play("Think");

                var L_HowToChangeLanguageSetting3_Text = "Or, you can use the Tab key to move here,";
                Agent_Speak(L_HowToChangeLanguageSetting3_Text);

                Agent_Play("Explain");

                var L_HowToChangeLanguageSetting4_Text = "Then use the arrow keys to make your selection.";
                Agent_Speak(L_HowToChangeLanguageSetting4_Text);

        }

        else {

                Agent_Play("Explain");

                var L_HowToChangeLanguageSetting5_Text = "You can also use the arrow keys to make your selection.";
                Agent_Speak(L_HowToChangeLanguageSetting5_Text);

        }

        Agent_Play("Blink");

}

function Agent_OnKeybdMenuHowToChangeKeyboard() {

        var elem = g.document.all("selKeyboard")

        Agent_MoveToElement(elem, "Left");

        var L_HowToChangeKeybdSetting1_Text = "To change your keyboard setting,";
        Agent_Speak(L_HowToChangeKeybdSetting1_Text);

        Agent_GestureAtElement(elem, "Left");

        var L_HowToChangeKeybdSetting2_Text = "Click your selection in this list.";
        Agent_Speak(L_HowToChangeKeybdSetting2_Text);

        if (g_strAgentLastFocusID != elem.id) {

                Agent_Play("Think");

                var L_HowToChangeKeybdSetting3_Text = "Or, you can use the Tab key to move here.";
                Agent_Speak(L_HowToChangeKeybdSetting3_Text);

                Agent_Play("Explain");

                var L_HowToChangeKeybdSetting4_Text = "Then use the arrow keys to make your selection.";
                Agent_Speak(L_HowToChangeKeybdSetting4_Text);

        }

        else {

                Agent_Play("Explain");

                var L_HowToChangeKeybdSetting5_Text = "You can also use the arrow keys to make your selection.";
                Agent_Speak(L_HowToChangeKeybdSetting5_Text);

        }

        Agent_Play("Blink");

}

function Agent_OnKeybdMenuAboutThisScreen() {

        Agent_MoveToElement(document.all("AssistImg"),"BottomCenterWidthExactBottom");

        Agent_Play("Explain");

        var L_KeybdIntro1_Text = "This is the region, language, and keyboard selection screen.";
        Agent_Speak(L_KeybdIntro1_Text);

        Agent_GestureAtElement(g.document.all("selRegion"), "Left");

        var L_KeybdIntro2_Text = "On this screen you can select the region of the world closest to where you live.";
        Agent_Speak(L_KeybdIntro2_Text);

        Agent_GestureAtElement(g.document.all("selLang"), "Left");

        var L_KeybdIntro3_Text = "Your region setting, when combined with your language setting here,";
        Agent_Speak(L_KeybdIntro3_Text);

        Agent_Play("Explain");

        var L_KeybdIntro4_Text = "Determines how information like currency, dates, and time are displayed.";
        Agent_Speak(L_KeybdIntro4_Text);

        Agent_Play("Think");

        var L_KeybdIntro5_Text = "For example, if you selected the United States as your region and English as your language setting,";
        Agent_Speak(L_KeybdIntro5_Text);

        Agent_Play("RestPose");

        var L_KeybdIntro6_Text = "Then monetary amounts would appear as dollars.";
        Agent_Speak(L_KeybdIntro6_Text);

        Agent_Play("Alert");

        var L_KeybdIntro7_Text = "However, if instead you chose United Kingdom as your region, they would be displayed using pounds.";
        Agent_Speak(L_KeybdIntro7_Text);

        Agent_Play("Blink");

        Agent_GestureAtElement(g.document.all("selKeyboard"), "Left");

        var L_KeybdIntro8_Text = "You can also select the keyboard type you are using.";
        Agent_Speak(L_KeybdIntro8_Text);

        Agent_Play("RestPose");

        var L_KeybdIntro9_Text = "For example, choosing United States 101 will set your computer to use a standard English language keyboard configuration.";
        Agent_Speak(L_KeybdIntro9_Text);

        Agent_Play("Blink");
        Agent_Play("Explain");

        var L_KeybdIntro10_Text = "Once you have made your selections,";
        Agent_Speak(L_KeybdIntro10_Text);

        Agent_Play("RestPose");

        var L_KeybdIntro11_Text = "Just click the Next button to go on.";
        Agent_Speak(L_KeybdIntro11_Text);

        Agent_Play("Blink");

}

function Agent_OnKeybdMenuHowToMoveToNextScreen() {

        Agent_Play("Think");

        var L_KeybdHowToMoveToNextScreen1_Text = "If you are satisfied with your current region, language, and keyboard settings,";
        Agent_Speak(L_KeybdHowToMoveToNextScreen1_Text);

        Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

        var L_KeybdHowToMoveToNextScreen2_Text = "Click the Next button to go on.";
        Agent_Speak(L_KeybdHowToMoveToNextScreen2_Text);

        Agent_Play("Blink");

}

function Agent_OnKeybdElementClick(elem) {

        var elemTemp;

        switch (g_strAgentLastFocusID) {

                case "selRegion":

                        elemTemp = g.document.all("selRegion");
                        var newRegionSetting = elemTemp.options(elemTemp.selectedIndex).text;

                        if (newRegionSetting != g_strRegionSetting) {

                                Agent_StopAll();

                                Agent_Play("Acknowledge");

                                Agent_MoveToElement(elemTemp,"Left");

                                Agent_Play("Pleased");

                                var L_ClickedRegion1_Text = "You have selected a new region setting.|You changed your region setting.";
                                Agent_Speak(L_ClickedRegion1_Text);

                                Agent_Play("Explain");

                                var L_ClickedRegion2_Text = "If you are satisfied with this selection, and your current language and current keyboard settings,";
                                Agent_Speak(L_ClickedRegion2_Text);

                                Agent_Play("Alert");

                                var L_ClickedRegion3_Text = "Click the Next button to go on.";
                                Agent_Speak(L_ClickedRegion3_Text);

                                Agent_Play("Blink");

                                g_strRegionSetting = newRegionSetting;

                        }

                        else
                                return;

                        break;

                case "selKeyboard":

                        elemTemp = g.document.all("selKeyboard");
                        var newKeyboardSetting = elemTemp.options(elemTemp.selectedIndex).text;

                        if (newKeyboardSetting != g_strKeyboardSetting) {

                                Agent_StopAll();

                                Agent_Play("Acknowledge");

                                Agent_MoveToElement(elemTemp,"Left");

                                Agent_Play("Pleased");

                                var L_ClickedKeyboard1_Text = "You have selected a new keyboard setting.|You changed your keyboard setting.";
                                Agent_Speak(L_ClickedKeyboard1_Text);

                                Agent_Play("Explain");

                                var L_ClickedKeyboard2_Text = "If you are satisfied with this selection and your current region and language settings,";
                                Agent_Speak(L_ClickedKeyboard2_Text);

                                Agent_Play("Alert");

                                var L_ClickedKeyboard3_Text = "Click the Next button to go on.";
                                Agent_Speak(L_ClickedKeyboard3_Text);

                                Agent_Play("Blink");

                                g_strKeyboardSetting = newKeyboardSetting;

                        }
                        else
                                return;

                        break;

                case "selLang":

                        elemTemp = g.document.all("selLang");
                        var newLangSetting = elemTemp.options(elemTemp.selectedIndex).text;

                        if (newLangSetting != g_strLangSetting) {

                                Agent_StopAll();

                                Agent_Play("Acknowledge");

                                Agent_MoveToElement(elemTemp,"Left");

                                Agent_Play("Pleased");

                                var L_ClickedLang1_Text = "You have selected a new language setting.|You changed your language setting.";
                                Agent_Speak(L_ClickedLang1_Text);

                                Agent_Play("Explain");

                                var L_ClickedLang2_Text = "If you are satisfied with this selection and your current region and keyboard settings,";
                                Agent_Speak(L_ClickedLang2_Text);

                                Agent_Play("Alert");

                                var L_ClickedLang3_Text = "Click the Next button to go on.";
                                Agent_Speak(L_ClickedLang3_Text);

                                Agent_Play("Blink");

                                g_strLangSetting = newLangSetting;

                        }
                        else
                                return;

                        break;
        }
}

// ------------- KeybdCmt Page (keybdcmt.htm) Scripts -----------------//

function Agent_KeybdCmtAddCommands() {

        var L_KeybdCmtAddCommands1_Text = "Tell me what to do &next";
        var L_KeybdCmtAddCommands2_Text = "Tell me about this &screen";
        var L_KeybdCmtAddCommands3_Text = "Tell me how to &move to the next screen";

        g_AgentCharacter.Commands.Add("Agent_KeybdCmtCommand_WhatToDoNext", L_KeybdCmtAddCommands1_Text);
        g_AgentCharacter.Commands.Add("Agent_KeybdCmtCommand_AboutThisScreen", L_KeybdCmtAddCommands2_Text);
        g_AgentCharacter.Commands.Add("Agent_KeybdCmtCommand_HowToMoveOn", L_KeybdCmtAddCommands3_Text);

        Agent_AddAssistantanceCommand();
}

function Agent_KeybdCmtIntro() {

}

function Agent_KeybdCmtCommand_AboutThisScreen() {

        Agent_Play("Pleased");

        var L_KeybdCmtIntro1_Text = "Your country or region, language, and keyboard settings have been changed.";
        Agent_Speak(L_KeybdCmtIntro1_Text);

        Agent_Play("Explain");

        var L_KeybdCmtIntro2_Text = "However, Windows must shut down and restart to be able to apply these settings.";
        Agent_Speak(L_KeybdCmtIntro2_Text);

        Agent_GestureAtElement(g.document.all("newregion"), "Left");

        var L_KeybdCmtIntro3_Text = "On this screen you can review your settings and proceed,";
        Agent_Speak(L_KeybdCmtIntro3_Text);

        Agent_Play("RestPose");

        var L_KeybdCmtIntro4_Text = "Or return to the previous screen, if you want to make further changes.";
        Agent_Speak(L_KeybdCmtIntro4_Text);

        Agent_Play("Blink");

}

function Agent_KeybdCmtCommand_WhatToDoNext() {

        Agent_GestureAtElement(g.document.all("newregion"), "Left");

        var L_KeybdCmtWhatToDoNext1_Text = "Review your settings here.";
        Agent_Speak(L_KeybdCmtWhatToDoNext1_Text);

        Agent_Play("Explain");

        var L_KeybdCmtWhatToDoNext2_Text = "Then click the Restart button to proceed.";
        Agent_Speak(L_KeybdCmtWhatToDoNext2_Text);

        Agent_Play("Think");

        var L_KeybdCmtWhatToDoNext3_Text = "Or if you want to go back and change your settings,";
        Agent_Speak(L_KeybdCmtWhatToDoNext3_Text);

        Agent_Play("RestPose");

        var L_KeybdCmtWhatToDoNext4_Text = "Click the Back button.";
        Agent_Speak(L_KeybdCmtWhatToDoNext4_Text);

        Agent_Play("Blink");

}

function Agent_KeybdCmtCommand_HowToMoveOn() {

        Agent_GestureAtElement(g.document.all("newregion"), "Left");

        var L_KeybdCmtHowToMoveOn1_Text = "If you are satisfied with your settings,";
        Agent_Speak(L_KeybdCmtHowToMoveOn1_Text);

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_KeybdCmtHowToMoveOn2_Text = "Just click the Restart button.";
        Agent_Speak(L_KeybdCmtHowToMoveOn2_Text);

        Agent_Play("RestPose");

        var L_KeybdCmtHowToMoveOn3_Text = "And Windows will automatically shut down and restart this process.";
        Agent_Speak(L_KeybdCmtHowToMoveOn3_Text);

        Agent_Play("Blink");

}

// --------------- Eula Page (neweula.htm) Scripts ----------------//

function Agent_EulaAddCommands() {

        var L_EulaMenuCommand1_Text = "Tell me what to do &next";
        var L_EulaMenuCommand2_Text = "Tell me how to &view more of the license agreement";
        var L_EulaMenuCommand3_Text = "Tell me about this &screen";
        var L_EulaMenuCommand4_Text = "Tell me how to &move to the next screen";

        // NOTE NOTE NOTE!!! The command name (i.e. the first parameter)
        // MUST be equal to the name of the function that handles the
        // command.

        g_AgentCharacter.Commands.Add("Agent_OnEulaMenuCommand1", L_EulaMenuCommand1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnEulaMenuCommand2", L_EulaMenuCommand2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnEulaMenuCommand3", L_EulaMenuCommand3_Text);
        g_AgentCharacter.Commands.Add("Agent_OnEulaMenuCommand4", L_EulaMenuCommand4_Text);

        Agent_AddAssistantanceCommand();
}

function Agent_OnEulaPreDisplayMenu() {

        if (g.btnNext.disabled) {

                var L_EulaMenuCommand5_Text = "Tell me &why the Next button isn't available";

                try {
                        g_AgentCharacter.Commands.Insert("Agent_OnEulaMenuCommand5", "Agent_OnEulaMenuCommand4",false,L_EulaMenuCommand5_Text);
                }
                catch (e) {
                }

        }

        else {

                try {
                        g_AgentCharacter.Commands.Remove("Agent_OnEulaMenuCommand5");
                }
                catch (e) {
                }

        }

}

function Agent_EulaIntro() {

}

function Agent_OnEulaMenuCommand1() {

        var L_EULACmdWhatNext1_Text = "If you have finished reading over the license agreement,";
        var L_EULACmdWhatNext2_Text = "Click Yes, if you accept this agreement,";
        var L_EULACmdWhatNext3_Text = "Or click No, if you do not accept the agreement.";
        var L_EULACmdWhatNext4_Text = "When you are ready to go on click the Next button.";
        var L_EULACmdWhatNext5_Text = "You also have to click Yes or No to select whether you accept this other agreement.";

        // Check to see if the user has selected either radio button for the MS EULA agreement
        if ((g.document.all("radioAgree").checked) || (g.document.all("radioDisAgree").checked)) {

                // The user has selected an option for the MS EULA so
                // check to see if an OEM EULA also exists on the page
                if (g.document.all("OEMEulaSpan").style.display !="none") {
						
						// An OEM EULA exists so 
                        // Check to see if the user selected an OEM EULA agreement option

                        if ((g.document.all("radioAgree2").checked) || (g.document.all("radioDisAgree2").checked)) {

                                // The user selected an OEM EULA option
                                Agent_Speak(L_EULACmdWhatNext4_Text);

                                Agent_Play("Blink");
                        }

                        // The user hasn't selected the OEM EULA option
                        
                        else {
                                // Move to the OEM EULA and give user instructions
                                Agent_GestureAtElement(g.document.all("txtEULA2"), "Left");
                                Agent_Speak(L_EULACmdWhatNext5_Text);

                                Agent_Play("Blink");
                        }

                }

                // The user has selected an option for the MS EULA
                // and there is no OEM EULA visible on the page
                else {
                        Agent_Speak(L_EULACmdWhatNext4_Text);
                }

        }

        // The user hasn't selected a MS EULA option
        else {

                Agent_Speak(L_EULACmdWhatNext1_Text);

                Agent_GestureAtElement(g.document.all("radioAgree"), "Left");
                Agent_Speak(L_EULACmdWhatNext2_Text);

                Agent_Play("Explain");
                Agent_Speak(L_EULACmdWhatNext3_Text);

                Agent_Play("Blink");

        }

}

function Agent_OnEulaMenuCommand2() {

        Agent_Play("Think");

        var L_HowToViewAgreement1_Text = "To view more of the license agreement,";
        Agent_Speak(L_HowToViewAgreement1_Text);

        Agent_Play("Explain");

        var L_HowToViewAgreement2_Text = "Move your mouse pointer over the text of the agreement and click.";
        Agent_Speak(L_HowToViewAgreement2_Text);

        Agent_Play("RestPose");

        var L_HowToViewAgreement3_Text = "Then use the Page Down and Page Up keys to scroll through the text.";
        Agent_Speak(L_HowToViewAgreement3_Text);

        Agent_Play("Blink");

}

function Agent_OnEulaMenuCommand3() {

        Agent_Play("Explain");

        var L_EulaIntro1_Text = "This is the Microsoft Windows license agreement screen.";
        Agent_Speak(L_EulaIntro1_Text);

        var elem = g.document.all("txtEULA")

        Agent_MoveToElement(elem, "Left");

        var L_EulaIntro2_Text = "In order to use Windows, you must agree to the terms of the agreement displayed here.";
        var L_EulaIntro6_Text = "Then click the Next button to go on.";

        Agent_GestureAtElement(elem, "Left");

        Agent_Speak(L_EulaIntro2_Text);

        var elem = g.document.all("radioAgree")

        Agent_MoveToElement(elem, "Left");

        var L_EulaIntro4_Text = "To accept the license agreement,";
        Agent_Speak(L_EulaIntro4_Text);

        Agent_GestureAtElement(elem, "Left");

        var L_EulaIntro5_Text = "Just click the Yes option,";
        Agent_Speak(L_EulaIntro5_Text);

        Agent_Play("Blink");

        // Check to see if the OEM EULA is visible
        if (g.document.all("OEMEulaSpan").style.display != "none") {

                // It is visible so tell the user about it
                Agent_GestureAtElement(g.document.all("txtEULA2"), "Left");

                var L_EulaTellUserAboutOEMEULA1_Text = "You will also need to agree to this license agreement by clicking its Yes option.";
                Agent_Speak(L_EulaTellUserAboutOEMEULA1_Text);

                Agent_Play("Explain");

                Agent_Speak(L_EulaIntro6_Text);

                Agent_Play("Blink");

        }

        // The OEM EULA isn't visible so just tell the user about the Next button
        else {

                Agent_Play("Explain");

                Agent_Speak(L_EulaIntro6_Text);

                Agent_Play("Blink");
        }

}

function Agent_OnEulaMenuCommand4() {

        var L_EulaHowToMoveToNextScreen1_Text = "To move to the next screen,";
        var L_EulaHowToMoveToNextScreen2_Text = "Click the Next button.";
        var L_EulaHowToMoveToNextScreen3_Text = "First, you will need to click the Yes or No option to indicate whether you accept the license agreement.";
        var L_EulaHowToMoveToNextScreen4_Text = "Then you can click the Next button to go on.";
        var L_EulaHowToMoveToNextScreen5_Text = "You will also need to click Yes or No for this agreement.";

        // check to see if the MS EULA option has been selected
        if ((g.document.all("radioAgree").checked) || (g.document.all("radioDisAgree").checked)) {

                // It has been selected so check to see if the OEM EULA is visible
                if (g.document.all("OEMEulaSpan").style.display != "none") {

                        // The OEM EULA is visible
                        // So check to see if the OEM EULA option is selected
                        if ((g.document.all("radioAgree2").checked) || (g.document.all("radioDisAgree2").checked)) {

                                // The OEM EULA option was selected
                                // so tell the user that to move to the next screen
                                // that they must press Next

                                Agent_Play("Think");
                                Agent_Speak(L_EulaHowToMoveToNextScreen1_Text);

                                Agent_Play("Suggest");
                                Agent_Speak(L_EulaHowToMoveToNextScreen2_Text);

                                Agent_Play("Blink");
                        }

                        // The OEM EULA option is not selected
                        else {
                                // Tell the user to select the OEM EULA option
                                Agent_GestureAtElement(g.document.all("txtEULA2"),"Left");
                                Agent_Speak(L_EulaHowToMoveToNextScreen5_Text);

                                Agent_Play("Pleased");
                                Agent_Speak(L_EulaHowToMoveToNextScreen4_Text);

                                Agent_Play("Blink");
                        }

                }

                // The OEM EULA is not visible
                // so tell the user to click the Next button
                else {
                        Agent_Play("Explain");
                        Agent_Speak(L_EulaHowToMoveToNextScreen1_Text);

                        Agent_Play("RestPose");
                        Agent_Speak(L_EulaHowToMoveToNextScreen2_Text);

                        Agent_Play("Blink");
                }

        }

        // The MS EULA option has not been selected
        else {

                // So move to the MS EULA and tell the user to select an option

                Agent_GestureAtElement(g.document.all("radioAgree"), "Left");

                Agent_Speak(L_EulaHowToMoveToNextScreen3_Text);

                // If the OEM EULA is visible
                if (g.document.all("OEMEulaSpan").style.display !="none") {

                        // The OEM EULA is visible,
                        // so check to see if the OEM EULA option has been selected
                        if ((g.document.all("radioAgree2").checked) || (g.document.all("radioDisAgree2").checked)) {

                                // OEM EULA option has been selected
                                // so tell the user to click Next

                                Agent_Play("Explain");
                                Agent_Speak(L_EulaHowToMoveToNextScreen4_Text);

                                Agent_Play("Blink");

                        }

                        // The OEM EULA option has not been selected
                        else {

                                // Tell the user to select an OEM EULA option
                                Agent_GestureAtElement(g.document.all("txtEULA2"),"Left");

                                Agent_Speak(L_EulaHowToMoveToNextScreen5_Text);

                                Agent_Play("Explain");
                                Agent_Speak(L_EulaHowToMoveToNextScreen4_Text);

                                Agent_Play("Blink");
                        }
                }

                // The OEM EULA is not visible
                else {
                        Agent_Play("Explain");

                        Agent_Speak(L_EulaHowToMoveToNextScreen4_Text);

                        Agent_Play("Blink");
                }

        }

}

function Agent_OnEulaMenuCommand5() {

        Agent_Play("Explain");

        var L_EulaWhyNextNotAvailable1_Text = "The Next button is not yet available because you have not chosen whether you accept this license agreement.";
        Agent_Speak(L_EulaWhyNextNotAvailable1_Text);

        var L_EulaWhyNextNotAvailable2_Text = "You must first click the Yes or No option.";

        //Check to see if the OEM EULA is visible
        if (g.document.all("OEMEulaSpan").style.display != "none") {

                //It is visible, so check to see MS EULA option is selected
                if ((g.document.all("radioAgree").checked) || (g.document.all("radioDisAgree").checked)) {

                        // It is checked so check the OEM EULA option
                        if (!(g.document.all("radioAgree2").checked) && !(g.document.all("radioDisAgree2").checked)) {
                                Agent_GestureAtElement(g.document.all("radioAgree2"), "Left");
                                Agent_Speak(L_EulaWhyNextNotAvailable2_Text);

                                Agent_Play("Blink");
                        }

                        // No Else needed because if both agreements are checked,
                        // the Next button should be enabled

                }

                // The OEM EULA is visible but the MS EULA option is not selected yet
                else {
                        // Move to the MS EULA options
                        Agent_GestureAtElement(g.document.all("radioAgree"),"Left");

                        // Tell the user to select an option here
                        Agent_Speak(L_EulaWhyNextNotAvailable2_Text);

                        Agent_Play("Blink");
                }

        }

        // The OEM EULA is not visible
        else {
                // Move to the MS EULA options
                Agent_GestureAtElement(g.document.all("radioAgree"),"Left");

                // Tell the user to select an option here
                Agent_Speak(L_EulaWhyNextNotAvailable2_Text);

                Agent_Play("Blink");
        }

}

function Agent_OnEulaElementClick(elem) {

        var L_UserAgreedToEULA2_Text = "Click the Next button to go on.";

        Agent_StopAll();

        Agent_MoveToElement(elem, "Left");

        if (elem.id == "radioAgree") {

                Agent_Play("Pleased");

                var L_UserAgreedToEULA1_Text = "Great! You decided to accept the Windows license agreement.";
                Agent_Speak(L_UserAgreedToEULA1_Text);

                Agent_Play("Blink");

                // Check to see if OEM EULA is visible
                if (g.document.all("OEMEulaSpan").style.display != "none") {

                        // OEM EULA is visible, but user has not selected OEM EULA
                        if (!(g.document.all("radioAgree2").checked) && !(g.document.all("radioDisAgree2").checked)) {

                                Agent_GestureAtElement(g.document.all("txtEULA2"),"Left");

                                var L_UserAgreedToEULA3_Text = "You also need to choose whether to accept this other agreement.";
                                Agent_Speak(L_UserAgreedToEULA3_Text);

                                Agent_Play("Blink");
                        }

                        // OEM EULA is visible and user has selected OEM EULA
                        else {
                                // Tell the user to click the Next button
                                Agent_Speak(L_UserAgreedToEULA2_Text);

                                Agent_Play("Blink");

                        }
                }

                // OEM EULA is not visible
                else {
                        // Tell the user to click the Next button
                        Agent_Speak(L_UserAgreedToEULA2_Text);

                        Agent_Play("Blink");

                }

        }

        // user clicked OEM EULA agreement option (we can assume OEM EULA is visible
        else if (elem.id == "radioAgree2") {

                var L_UserAgreedToOEMEULA1_Text = "You decided to accept this license agreement.";
                Agent_Speak(L_UserAgreedToOEMEULA1_Text);

                // OEM EULA is visible, so check to see if used selected MS EULA option
                if ((g.document.all("radioAgree").checked) || (g.document.all("radioDisAgree").checked)) {

                        // User did select MS EULA option so tell them to click Next
                        Agent_Play("Explain");
                        Agent_Speak(L_UserAgreedToEULA2_Text);

                        Agent_Play("Blink");

                }

                // OEMEULA is showing but MS EULA not selected yet
                else {

                        // Tell user to click the MS EULA option
                        Agent_GestureAtElement(g.document.all("txtEULA"),"Left");

                        var L_UserHasNotAgreedToMSEULA1_Text = "You still need to also choose to accept the Microsoft Windows license agreement.";
                        Agent_Speak(L_UserHasNotAgreedToMSEULA1_Text);

                        Agent_Play("Blink");

                }

        }

        else if ((elem.id == "radioDisAgree") || (elem.id == "radioDisAgree2")) {

                Agent_Play("Sad");

                var L_UserDisagreedToEULA1_Text = "You have decided not to accept this license agreement.";
                Agent_Speak(L_UserDisagreedToEULA1_Text);

                Agent_Play("Decline");

                var L_UserDisagreedToEULA2_Text = "You will not be able to use Microsoft Windows.";
                Agent_Speak(L_UserDisagreedToEULA2_Text);

                Agent_Play("RestPose");

                // Check to see if the MS EULA selected
                if ((g.document.all("radioAgree").checked) || (g.document.all("radioDisAgree").checked)) {

                        // Check to see if the OEM EULA is visible
                        if (g.document.all("OEMEulaSpan").style.display != "none" ) {

                                // The MS EULA option has been selected
                                // So check the OEM EULA option
                                if ((g.document.all("radioAgree2").checked) || (g.document.all("radioDisAgree2").checked)) {

                                        // The OEM EULA option has been selected
                                        // so tell the user to click the Next button
                                        var L_UserDisagreedToEULA3_Text = "Click the Next button for further information.";
                                        Agent_Speak(L_UserDisagreedToEULA3_Text);

                                        Agent_Play("Blink");
                                }

                                // The OEM EULA option hasn't been selected yet
                                else {

                                        Agent_GestureAtElement(g.document.all("txtEULA2"),"Left");

                                        var L_UserHasntSelectedOEMEULAOption1_Text = "You will need to also choose whether you agree with this agreement.";
                                        Agent_Speak(L_UserHasntSelectedOEMEULAOption1_Text);

                                        Agent_Play("Blink");
                                }

                        }

                        // The OEM EULA isn't visible
                        // Nothing else to do
                }

                // The MS EULA option isn't selected
                else {

                        Agent_GestureAtElement(g.document.all("txtEULA"), "Left");

                        var L_UserHasntSelectedMSEULAOption1_Text = "You will need to choose whether you accept the Microsoft Windows license agreement.";
                        Agent_Speak(L_UserHasntSelectedMSEULAOption1_Text);

                        Agent_Play("Blink");

                }

        }

}

// --------------- BadEula Page (badeula.htm) Scripts ----------------//

function Agent_BadEulaAddCommands() {

        var L_BadEulaMenuCommand1_Text = "Tell me what to do &next";
        var L_BadEulaMenuCommand2_Text = "Tell me about this &screen";
        var L_BadEulaMenuCommand3_Text = "Tell me how to &move to the next screen";

        // NOTE NOTE NOTE!!! The command name (i.e. the first parameter)
        // MUST be equal to the name of the function that handles the
        // command.

        g_AgentCharacter.Commands.Add("Agent_OnBadEulaTellMeWhatToDoNext", L_BadEulaMenuCommand1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnBadEulaTellMeAboutThisScreen", L_BadEulaMenuCommand2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnBadEulaTellMeHowToMoveToNextScreen", L_BadEulaMenuCommand3_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_BadEulaIntro() {
        // no code for now
}

function Agent_OnBadEulaTellMeWhatToDoNext() {

        Agent_GestureAtElement(g.btnBack, "TopCenterWidth");

        var L_BadEulaWhatToDoNext1_Text = "Click Back if you want to return to the previous screen to accept the license agreement.";
        Agent_Speak(L_BadEulaWhatToDoNext1_Text);

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");
        
        var L_BadEulaWhatToDoNext2_Text = "Or click Shutdown to confirm that you want to stop using Windows and shut down your computer.";
        Agent_Speak(L_BadEulaWhatToDoNext2_Text);

        Agent_Play("Blink");

}

function Agent_OnBadEulaTellMeAboutThisScreen() {

        Agent_Play("Explain");

        var L_BadEulaTellMeAboutThisScreen1_Text = "On the previous screen you chose not to accept the license agreement.";
        Agent_Speak(L_BadEulaTellMeAboutThisScreen1_Text);

        Agent_Play("Sad");

        var L_BadEulaTellMeAboutThisScreen2_Text = "The result is that you will not be able to use Windows.";
        Agent_Speak(L_BadEulaTellMeAboutThisScreen2_Text);

        Agent_Play("Pleased");

        var L_BadEulaTellMeAboutThisScreen3_Text = "However, on this screen, you can choose to return to the previous screen and accept the agreement!";
        Agent_Speak(L_BadEulaTellMeAboutThisScreen3_Text);

        Agent_Play("RestPose");

        var L_BadEulaTellMeAboutThisScreen4_Text = "Or confirm that you want to stop using Windows and shut down your computer.";
        Agent_Speak(L_BadEulaTellMeAboutThisScreen4_Text);

        Agent_Play("Blink");

}

function Agent_OnBadEulaTellMeHowToMoveToNextScreen() {

		Agent_Play("Explain");
		
        var L_BadEulaTellMeHowToMoveToNextScreen1_Text = "To be able to continue with this process and begin using Windows,";
        Agent_Speak(L_BadEulaTellMeHowToMoveToNextScreen1_Text);

		Agent_Play("Alert");
		
        var L_BadEulaTellMeHowToMoveToNextScreen2_Text = "You must accept the license agreement.";
        Agent_Speak(L_BadEulaTellMeHowToMoveToNextScreen2_Text);
		
        Agent_GestureAtElement(g.btnBack, "TopCenterWidth");

        var L_BadEulaTellMeHowToMoveToNextScreen3_Text = "Click the Back button to return to the previous screen.";
        Agent_Speak(L_BadEulaTellMeHowToMoveToNextScreen3_Text);
        
        Agent_Play("Blink");

}

// --------------- Product Key Page(prodkey.htm) Scripts ----------------//

function Agent_ProductKeyAddCommands() {

        var L_ProductKeyAddCommands1_Text = "Tell me what I need to do &next";
        var L_ProductKeyAddCommands2_Text = "Tell me about the Product &ID";
        var L_ProductKeyAddCommands3_Text = "Tell me about this &screen";
        var L_ProductKeyAddCommands5_Text = "Tell me how to &move to the next screen";

        g_AgentCharacter.Commands.Add("Agent_OnProductKey_AboutFillingOut", L_ProductKeyAddCommands1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnProductKey_About", L_ProductKeyAddCommands2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnProductKey_AboutThisScreen", L_ProductKeyAddCommands3_Text);
        g_AgentCharacter.Commands.Add("Agent_OnProductKey_HowToMoveOn",L_ProductKeyAddCommands5_Text);

        Agent_AddAssistantanceCommand();
}

function Agent_OnProductKeyPreDisplayMenu() {

        if (g.btnNext.disabled) {

                var L_ProductKeyAddCommands4_Text = "Tell me &why the Next button isn't available";

                try {
                        g_AgentCharacter.Commands.Insert("Agent_OnProductKey_WhyNextNotAvailable","Agent_OnProductKey_HowToMoveOn",false,L_ProductKeyAddCommands4_Text);
                }
                catch (e) {
                }

        }

        else {

                try {
                        g_AgentCharacter.Commands.Remove("Agent_OnProductKey_WhyNextNotAvailable");
                }
                catch (e) {
                }

        }

}

function Agent_ProductKeyIntro() {

}

function Agent_OnProductKey_AboutThisScreen() {

        var elemFirst = g.document.all("pid1");

        Agent_MoveToElement(elemFirst, "Left", kdwAgentMoveSpeed);

        Agent_Play("Explain");

        var L_ProductKeyIntro1_Text = "On this screen, you enter your product key that should have been provided by your computer manufacturer.";
        Agent_Speak(L_ProductKeyIntro1_Text);

        Agent_Play("Suggest");

        var L_ProductKeyIntro2_Text = "Check the Windows \"Getting Started\" guide, or the CD cover, for the 25 character product key.";
        Agent_Speak(L_ProductKeyIntro2_Text);

        Agent_GestureAtElement(elemFirst, "Left");

        var L_ProductKeyIntro3_Text = "Any letters you type here will automatically be entered as capital letters.";
        Agent_Speak(L_ProductKeyIntro3_Text);

        Agent_Play("Blink");

}

function Agent_OnProductKeyGotFocus(elem) {

    var dir;

    // We're either going to move to the left side of
    // the first element, or the right side of the last
    // one (except in BiDi where we stay left)

	if (g.document.dir == "rtl") {
		elem = g.document.all("pid1");
		dir = "Left"
	}
	
	else {	
        if (elem.tabIndex <= 3) {

                if (elem.id != "pid1")
                        elem = g.document.all("pid1");

                dir = "Left";
        }
        else {

                if (elem.id != "pid5")
                        elem = g.document.all("pid5");

                dir = "Right";
        }

 
	}
        // Only move if the element changed from the one that
        // we're currently looking at.
	
        if (Agent_IsLooking() && (elem == g_AgentLookElement))
                return;

        if (Agent_IsLooking())
                Agent_MoveToElement(elem, dir, 0);
        else
                Agent_MoveToElement(elem, dir, kdwAgentMoveSpeed);
}

function Agent_CheckProductKeyFilled() {

        // Make sure we're still on the product key page. It's
        // possible that we're not due to the use of the timer.

        if (g_strAgentCurrentPage != "ProductKey")
                return;

        var pidStr;

        // Is the product key full?

        for (i=0; i < 5; ++i) {

                pidStr = "pid" + (i+1);

                if (g.document.all(pidStr).value.length != 5)
                        return;
        }

		Agent_StopAll();
        Agent_Play("Pleased");

}

function Agent_OnProductKeyKeyboardHelper(elem, keyCode) {

        // Pretty much the same as Agent_OnKeyDown. But, we can't
        // rely on g.event.keyCode, etc.

        if (g_bAgentIgnoreEvents)
                return;

        // Hmmmm

        if (elem.id == "")
                return;

        // If we don't have Agent, we're done

        if (null == g_AgentCharacter)
                return;

        // We're not idle

        Agent_StopPageIdleTimer();

        // If the character is currently hidden, we don't
        // do anything.

        if (!g_AgentCharacter.Visible)
                return;

        Agent_OnProductKeyKeyDown(elem, keyCode);

        // Queue a bookmark to start idle

        QueueStartPageIdleTimer();
}

function Agent_OnProductKeyKeyDown(elem, keyCode) {

	switch (elem.id) {
		case "pid1":
		case "pid2":
		case "pid3":
		case "pid4":
		case "pid5":

			var bStop = false;

			// If we aren't looking at the control, stop what we're
			// doing and immediately move to the control. Then, start
			// looking at it.

			if (!Agent_IsLooking()) {
				bStop = true;
			}
        
			else {

            // Hmmmm. This is really an _ASSERT.

				if (null == g_AgentLookElement)
					return;
					
				if (g.document.dir == "rtl") 
					bStop = false;
					
				else {	

					// We need to stop the character if we're changing sides

					if ((elem.tabIndex <= 3) && (g_AgentLookElement.tabIndex > 3))
						bStop = true;
                
					else if ((elem.tabIndex > 3) && (g_AgentLookElement.tabIndex <= 3))
						bStop = true;
				}
				
			}

			if (bStop) {

                Agent_StopAll();
                
                if (g.document.dir == "rtl") {
					Agent_MoveToElement(g.document.all("pid1"), "Left",0);
					Agent_StartLookingAtElement(g.document.all("pid1"), "LookLeft");
                }
                
                else {

					if (elem.tabIndex <= 3) {
						Agent_MoveToElement(g.document.all("pid1"), "Left", 0);
						Agent_StartLookingAtElement(g.document.all("pid1"), "LookLeft");
					}
                
					else {
						Agent_MoveToElement(g.document.all("pid5"), "Right", 0);
						Agent_StartLookingAtElement(g.document.all("pid5"), "LookRight");
					}
					
				}
				
			}
        
			else {

				// We're already looking at it, just keep at it

                Agent_KeepLooking();
			}

			// NOTE: we can't check here to see if the product key is
			// full. We have to get out of the synchronous event. So,
			// just start a short timer to check. If the product key is
			// full, we give the user some encouragement.

			window.setTimeout("Agent_CheckProductKeyFilled()", 100);
			
			break;
        
		default:
			return;
			
	}
			
}

function Agent_ProductKeyNoKeys() {

        Agent_Play("Confused");

        var L_ProductKeyNoKeys31_Text = "You can type, or click the buttons below, to enter your product key. | Your product key is a set of 25 letters and numbers typically found on your Windows CD cover. | You can find your product key on the Windows \"Getting Started\" guide or the CD cover. | If your computer manufacturer did not provide you with a product key, please call %s.";
        var re = /%s/i;

        Agent_Speak(L_ProductKeyNoKeys31_Text.replace(re, L_PhoneNumberLegit_Text));

        Agent_Play("RestPose");
}

function Agent_ProductKeyBadPart(elem) {

        Agent_Play("Decline");

        if (elem.tabIndex == 1)
                Agent_GestureAtElement(elem, "Left");
        else if (elem.tabIndex == 5)
                Agent_GestureAtElement(elem, "Right");
        else
                Agent_GestureAtElement(elem, "TopCenterWidth");

        var L_ProductKeyBadPart1_Text = "This part of your product key doesn't look quite right to me.";
        Agent_Speak(L_ProductKeyBadPart1_Text);

        Agent_Play("Confused");

        var L_ProductKeyBadPart2_Text = "You need to include all 25 characters of the product key. | Each part should consist of 5 letters or numbers.";
        Agent_Speak(L_ProductKeyBadPart2_Text);

        Agent_Play("Blink");
}

function Agent_OnProductKey_About() {

        Agent_StopAll();
        Agent_Play("Explain");

        var L_AboutProductKey1_Text = "Every copy of Windows produced by Microsoft is coded with a unique product key.";
        Agent_Speak(L_AboutProductKey1_Text);

        Agent_Play("Blink");

        var L_AboutProductKey2_Text = "The product key helps assure you that you have purchased a genuine Microsoft product.";
        Agent_Speak(L_AboutProductKey2_Text);

        Agent_Play("Explain");

        var L_AboutProductKey3_Text = "And it helps protect you from a pirated copy of Windows.";
        Agent_Speak(L_AboutProductKey3_Text);

        Agent_Play("Pleased");

        var L_AboutProductKey4_Text = "The product key also qualifies you for certain customer benefits, such as support, marketing services, upgrades and Web offers.";
        Agent_Speak(L_AboutProductKey4_Text);

        Agent_Play("Blink");
}

function Agent_OnProductKey_AboutFillingOut() {

        Agent_StopAll();

        var pidStr;

        // Is the product key full?

        for (i=0; i < 5; ++i) {

                pidStr = "pid" + (i+1);

                // if the pid isn't full
                if (g.document.all(pidStr).value.length != 5) {

                        Agent_GestureAtElement(g.document.all(pidStr),"TopCenterWidth");

                        var L_ProductKeyWhatToDoNext1_Text = "You need to fill in this part of your product key.|This part of your product key isn't complete yet.|You need to complete entering your product key.";
                        Agent_Speak(L_ProductKeyWhatToDoNext1_Text);

                        Agent_Play("Explain");

                        var L_ProductKeyWhatToDoNext2_Text = "Use your keyboard, or click the handy buttons below, to enter the letters and numbers in your product key.";
                        Agent_Speak(L_ProductKeyWhatToDoNext2_Text);

                        Agent_Play("Blink");

                        return;
                }

        }

        Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

        var L_ProductKeyWhatToDoNext3_Text = "Click the Next button to go on.";
        Agent_Speak(L_ProductKeyWhatToDoNext3_Text);

        Agent_Play("Blink");

}

function Agent_OnProductKey_HowToMoveOn() {

        // Is the product key full?

        for (i=0; i < 5; ++i) {

                pidStr = "pid" + (i+1);

                // if the pid isn't full
                if (g.document.all(pidStr).value.length != 5) {

                        Agent_Play("Think");

                        var L_ProductKeyHowToMoveOn1_Text = "Before you can move on to the next screen,";
                        Agent_Speak(L_ProductKeyHowToMoveOn1_Text);

                        Agent_GestureAtElement(g.document.all(pidStr),"TopCenterWidth");

                        var L_ProductKeyHowToMoveOn2_Text = "You'll need to complete entering your product key.";
                        Agent_Speak(L_ProductKeyHowToMoveOn2_Text);

                        Agent_Play("Explain");

                        var L_ProductKeyHowToMoveOn3_Text = "Then click the Next button to go on.";
                        Agent_Speak(L_ProductKeyHowToMoveOn3_Text);

                        Agent_Play("Blink");

                        return;
                }

        }

        Agent_Play("Suggest");

        var L_ProductKeyHowToMoveOn4_Text = "When you are done entering your product key,";
        Agent_Speak(L_ProductKeyHowToMoveOn4_Text);

        Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

        var L_ProductKeyHowToMoveOn5_Text = "Click the Next button.";
        Agent_Speak(L_ProductKeyHowToMoveOn5_Text);

        Agent_Play("Blink");

}

function Agent_OnProductKey_WhyNextNotAvailable() {

        Agent_Play("Decline");

        var L_OnProductKeyWhyNextNotAvailable1_Text = "The Next button is not available because you have not yet completed entering a valid product key.";
        Agent_Speak(L_OnProductKeyWhyNextNotAvailable1_Text);

        Agent_Play("Explain");

        var L_OnProductKeyWhyNextNotAvailable2_Text = "You must enter a valid product key.";
        Agent_Speak(L_OnProductKeyWhyNextNotAvailable2_Text);

        Agent_Play("RestPose");

        var L_OnProductKeyWhyNextNotAvailable3_Text = "Then you will be able to click the Next button to go on.";
        Agent_Speak(L_OnProductKeyWhyNextNotAvailable3_Text);

        Agent_Play("Blink");

}

// ----------------Reg1 Page (reg1.htm) Scripts ---------------//

function Agent_Reg1AddCommands() {

        var L_Reg1MenuCommand1_Text = "Tell me what to do &next";
        var L_Reg1MenuCommand2_Text = "Tell me how to &register";
        var L_Reg1MenuCommand3_Text = "Tell me about the &value of registering";
        var L_Reg1MenuCommand4_Text = "Tell me how to &find out more about the privacy policy";
        var L_Reg1MenuCommand5_Text = "Tell me about this &screen";
        var L_Reg1MenuCommand6_Text = "Tell me how to &move to the next screen";

        // NOTE NOTE NOTE!!! The command name (i.e. the first parameter)
        // MUST be equal to the name of the function that handles the
        // command.

        g_AgentCharacter.Commands.Add("Agent_OnReg1MenuCommand1", L_Reg1MenuCommand1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnReg1MenuCommand2", L_Reg1MenuCommand2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnReg1MenuCommand3", L_Reg1MenuCommand3_Text);
        g_AgentCharacter.Commands.Add("Agent_OnReg1MenuCommand4", L_Reg1MenuCommand4_Text);
        g_AgentCharacter.Commands.Add("Agent_OnReg1MenuCommand5", L_Reg1MenuCommand5_Text);
        g_AgentCharacter.Commands.Add("Agent_OnReg1MenuCommand6", L_Reg1MenuCommand6_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_Reg1Intro() {

}

function Agent_OnReg1MenuCommand1() {

        if (g.document.all("radioRegNeedPP").checked) {

                Agent_GestureAtElement(g.document.all("radioRegNeedPP"),"Left");

                var L_TellUserAboutRegOption11_Text = "Your option is currently set to begin the registration process.";
                Agent_Speak(L_TellUserAboutRegOption11_Text);

                Agent_Play("Pleased");

                var L_TellUserAboutRegOption12_Text = "All you have to do now is click the Next button to begin.";
                Agent_Speak(L_TellUserAboutRegOption12_Text);

                Agent_Play("Blink");

                Agent_Play("Decline");

                var L_TellUserAboutRegOption13_Text = "But if you prefer not to register.";
                Agent_Speak(L_TellUserAboutRegOption13_Text);

                Agent_Play("RestPose");

                var elem = g.document.all("radioRegLater");

                Agent_MoveToElement(elem,"Left",0);
                Agent_GestureAtElement(elem,"Left");

                var L_TellUserAboutRegOption14_Text = "Click this last option.";
                Agent_Speak(L_TellUserAboutRegOption14_Text);

                Agent_Play("Blink")

        }

        else if (g.document.all("radioRegLater").checked) {

                Agent_MoveToElement(g.document.all("radioRegLater"),"Left");

                Agent_Play("Decline");

                var L_TellUserAboutRegOption31_Text = "Your option is currently set to not register your copy of Windows at this time.";
                Agent_Speak(L_TellUserAboutRegOption31_Text);

                Agent_GestureAtElement(g.document.all("radioRegLater"),"Left");

                Agent_Play("Sad");

                var L_TellUserAboutRegOption32_Text = "You won't be able to take advantage of the benefits of being a registered Windows user.";
                Agent_Speak(L_TellUserAboutRegOption32_Text);

                Agent_Play("RestPose");

                var L_TellUserAboutRegOption33_Text = "Click the Next button and you will skip the rest of the registration section.";
                Agent_Speak(L_TellUserAboutRegOption33_Text);

                Agent_Play("Pleased");

                var L_TellUserAboutRegOption34_Text = "However, if you would like to register,";
                Agent_Speak(L_TellUserAboutRegOption34_Text);

                var elem = g.document.all("radioRegNeedPP");

                Agent_MoveToElement(elem,"Left",0);
                Agent_GestureAtElement(elem,"Left");

                var L_TellUserAboutRegOption35_Text = "Click this option.";
                Agent_Speak(L_TellUserAboutRegOption35_Text);

                Agent_Play("Blink")

        }

}

function Agent_OnReg1MenuCommand2() {

        var L_TellUserHowToRegister1_Text = "To register your copy of Windows,";
        Agent_Speak(L_TellUserHowToRegister1_Text);

        Agent_GestureAtElement(g.document.all("radioRegNeedPP"), "Left");

        var L_TellUserHowToRegister2_Text = "Click your registration option here.";
        Agent_Speak(L_TellUserHowToRegister2_Text);

        Agent_Play("Explain");

        var L_TellUserHowToRegister3_Text = "Then click the Next button to go on.";
        Agent_Speak(L_TellUserHowToRegister3_Text);

        Agent_Play("Blink");

}

function Agent_OnReg1MenuCommand3() {

        Agent_Play("Explain");

        var L_TellAboutReg11_Text = "When you register your copy of Windows, you become eligible for a number of Microsoft customer benefits.";
        Agent_Speak(L_TellAboutReg11_Text);

        Agent_Play("Pleased");

        var L_TellAboutReg12_Text = "These include being notified of product updates  and access to Microsoft's award-winning product support services.";
        Agent_Speak(L_TellAboutReg12_Text);

        Agent_Play("Blink");

}

function Agent_OnReg1MenuCommand4() {

        var L_Reg1TellMoreAboutPrivacy1_Text = "To find out more about Microsoft's privacy policy,";
        Agent_Speak(L_Reg1TellMoreAboutPrivacy1_Text);

        Agent_GestureAtElement(g.document.all("Reg1Info"), "Left");

        var L_Reg1TellMoreAboutPrivacy2_Text = "Click the link in this paragraph.";
        Agent_Speak(L_Reg1TellMoreAboutPrivacy2_Text);

}

function Agent_OnReg1MenuCommand5() {

        Agent_MoveToElement(document.all("AssistImg"),"BottomCenterWidthExactBottom");

        Agent_Play("Explain");

        var L_Reg1Intro1_Text = "This is the beginning of the registration section.";
        Agent_Speak(L_Reg1Intro1_Text);

        Agent_Play("RestPose");

        var L_Reg1Intro2_Text = "Here you will be able to register your copy of Windows.";
        Agent_Speak(L_Reg1Intro2_Text);

        Agent_Play("Explain");

        var L_Reg1Intro3_Text = "When you do, you become eligible for a number of Microsoft customer benefits.";
        Agent_Speak(L_Reg1Intro3_Text);

        Agent_Play("Pleased");

        var L_Reg1Intro4_Text = "These include being notified of product updates  and access to Microsoft's award-winning product support services.";
        Agent_Speak(L_Reg1Intro4_Text);

        Agent_MoveToElement(g.document.all("radioRegNeedPP"),"Left");

        Agent_Play("Explain");

        var L_Reg1Intro5_Text = "On this screen, you can decide how you would like to register.";
        Agent_Speak(L_Reg1Intro5_Text);

        Agent_GestureAtElement(g.document.all("radioRegNeedPP"),"Left");

        Agent_Play("Think");

        var L_Reg1Intro6_Text = "Oh, and by the way,";
        Agent_Speak(L_Reg1Intro6_Text);

        Agent_Play("RestPose");

        Agent_MoveToElement(g.document.all("Reg1Info"),"Left");

        Agent_Play("Explain");

        var L_Reg1Intro7_Text = "If you want to find out more about Microsoft's privacy policy.";
        Agent_Speak(L_Reg1Intro7_Text);

        Agent_GestureAtElement(g.document.all("Reg1Info"),"Left");

        var L_Reg1Intro8_Text = "Click on the link in this paragraph.";
        Agent_Speak(L_Reg1Intro8_Text);

        Agent_Play("Blink");

}

function Agent_OnReg1MenuCommand6() {

        Agent_Play("Explain");

        var L_Reg1TellUserHowToMoveToNextPage1_Text = "If you are satisfied with your registration option,";
        Agent_Speak(L_Reg1TellUserHowToMoveToNextPage1_Text);

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_Reg1TellUserHowToMoveToNextPage2_Text = "Click the Next button to go on.";
        Agent_Speak(L_Reg1TellUserHowToMoveToNextPage2_Text);

        Agent_Play("Blink");

}

function Agent_OnReg1ElementClick(elem) {

        Agent_StopAll();

        Agent_Play("Acknowledge");

        Agent_MoveToElement(elem, "Left");

        switch (elem.id) {

                case "radioRegNeedPP":

                        Agent_Play("Pleased");

                        var L_UserClickedRegNeedPPOption1_Text = "Great! You have selected to register your copy of Windows.";
                        Agent_Speak(L_UserClickedRegNeedPPOption1_Text);

                        Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

                        var L_UserClickedRegNeedPPOption2_Text = "Now just click the Next button to go on.";
                        Agent_Speak(L_UserClickedRegNeedPPOption2_Text);

                        Agent_Play("Blink");

                        break;

                case "radioRegLater":

                        Agent_Play("Sad");

                        var L_UserClickedRegLaterOption1_Text = "You have chosen not to register at this time.";
                        Agent_Speak(L_UserClickedRegLaterOption1_Text);

                        Agent_Play("Uncertain");

                        var L_UserClickedRegLaterOption2_Text = "If you are sure this is your choice.";
                        Agent_Speak(L_UserClickedRegLaterOption2_Text);

                        Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

                        var L_UserClickedRegLaterOption3_Text = "Click the Next button to go on.";
                        Agent_Speak(L_UserClickedRegLaterOption3_Text);

                        Agent_Play("Blink");

                        break;
        }

}




// --------------- Reg3 Page (reg3.htm) Scripts ----------------//

function Agent_Register3AddCommands() {

        var L_Register3AddCommands1_Text = "Tell me what to do &next";
        var L_Register3AddCommands2_Text = "Tell me ho&w I change information";
        var L_Register3AddCommands3_Text = "Tell me about sharing &information";
        var L_Register3AddCommands4_Text = "Tell me about this &screen";
        var L_Register3AddCommands5_Text = "Tell me how to &move to the next screen";

        g_AgentCharacter.Commands.Add("Agent_OnRegister3Command_WhatToDoNext", L_Register3AddCommands1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnRegister3Command_AboutChanging", L_Register3AddCommands2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnRegister3Command_AboutSharing", L_Register3AddCommands3_Text);
        g_AgentCharacter.Commands.Add("Agent_OnRegister3Command_AboutThisScreen", L_Register3AddCommands4_Text);
        g_AgentCharacter.Commands.Add("Agent_OnRegister3Command_HowToMoveOn", L_Register3AddCommands5_Text);

        Agent_AddAssistantanceCommand();
}

function Agent_Register3Intro() {
}

function Agent_OnRegister3Command_AboutThisScreen() {

        // General Edit Control Instructions

        Agent_Play("Explain");

        var L_Register3Intro1_Text = "To register your copy of Microsoft Windows, you'll need to fill in the information on this screen.";
        Agent_Speak(L_Register3Intro1_Text);

        Agent_Play("Pleased");

        var L_Register3Intro2_Text = "If you can fill out all the registration boxes, that would be great.";
        Agent_Speak(L_Register3Intro2_Text);

        Agent_Play("Alert");
        
        var L_Register3Intro3_Text = "However, we will need at least information for the boxes labeled with the * character.";
        Agent_Speak(L_Register3Intro3_Text);

        Agent_Play("Explain");

        var L_Register3Intro4_Text = "When you're done, just click the Next button.";
        Agent_Speak(L_Register3Intro4_Text);

		Agent_Play("Blink");
		
        Agent_MoveToElement(document.all("AssistImg"),"BottomCenterWidthExactBottom");

}

function Agent_OnRegister3KeyDown(elem, keyCode) {

	switch (elem.id) {
		case "UserFirstName":
		case "UserMiddleName":
        case "UserLastName":
        case "UserAddress":
        case "UserAddress2":
        case "UserCity":
        case "UserStateTextBox":
        case "UserZipCode":
		case "UserEmailAddress":
        case "selUSState":
        case "selCAProvince":
        case "selCountry":
        case "sharems":
        case "shareoem":
	    
	        // Is it the Tab (or Shift-Tab) key?
	
	        if (keyCode == 9) {

                // We don't want to start looking in this case
                // because we'll wind up looking at the wrong
                // thing. We will get a GotFocus event as a result
                // of the tab key which will move us along.

                return;
		    }

			// If we aren't looking at the control, stop what we're
			// doing and immediately move to the control. Then, start
			// looking at it.

			if (!Agent_IsLooking()) {

                Agent_StopAll();

                var dir;

                if (elem.type == "checkbox")
                
					if (g.document.dir == "rtl") {
						
						if (elem.id == "sharems")
							dir = "TopCenterWidth";
						
						else 
							dir = "BottomCenterWidth";
					}
					
					else
                        dir = "Left";

                else {
                        if ((elem.id == "UserZipCode") && !IsFarEastLocale()) {
                                
                                if (g.document.dir == "rtl")
									dir = "Left";
									
                                else 
									dir = "TopRight";
                        }
                        else {	
								if (g.document.dir == "rtl")
									dir = "Left";
								else
									dir = "Right";
						}
						
                }

                Agent_MoveToElement(elem, dir, 0);

                if ((dir == "TopRight") || (dir == "TopCenterWidth"))
                    Agent_StartLookingAtElement(elem, "LookDown");
                        
				else if (dir == "BottomCenterWidth")
					Agent_StartLookingAtElement(elem, "LookUp");
					
                else
                    Agent_StartLookingAtElement(elem, "Look" + dir);
			}
        
			else {

                // We're already looking at it, just keep at it

                Agent_KeepLooking();
			}
			
			break;
	
		default:
			return;
					
	}
				
}

function Agent_OnRegister3GotFocus(elem) {

        var dir;

        if (elem.type == "checkbox"){
			
			if (g.document.dir == "rtl") {
			
				if (elem.id == "sharems")
					dir = "TopCenterWidth"
			
				else
					dir = "BottomCenterWidth"
			
			}	
			
			else
				dir = "Left";

        }
        
        else {

                // removed Country as text boxes spec change

                if ((elem.id == "UserZipCode")&& !IsFarEastLocale()) {
            
					if (g.document.dir == "rtl")
						dir = "Left"
						
                    else 
						dir = "TopRight";
				}
						
                else {
					
					if (g.document.dir == "rtl")
						dir = "Left"
					
					else
						dir = "Right";
				}
				
        }

        Agent_StopAll();

        Agent_MoveToElement(elem, dir, 0);

        if ((dir == "TopRight") || (dir == "TopCenterWidth"))
            Agent_StartLookingAtElement(elem, "LookDown");
        
        else if (dir == "BottomCenterWidth")
			Agent_StartLookingAtElement(elem, "LookUp");	
        
        else
            Agent_StartLookingAtElement(elem, "Look" + dir);

        // Keep track of whether dropdowns have ever had
        // focus.

        switch (elem.id) {
                case "selUSState":
                        g_bAgentRegister3VisitState = true;
                        break;

                case "selCAProvince":
                        g_bAgentRegister3VisitProvince = true;
                        break;

                case "selCountry":
                        g_bAgentRegister3VisitCountry = true;
                        break;
        }
}

function Agent_OnRegister3Command_WhatToDoNext() {

        var nextControl = Agent_Register3IsComplete();

        if (null == nextControl)
                Agent_EncourageNextButton();
        else
                Agent_Register3EncourageInteraction(nextControl);

}

function Agent_OnRegister3Command_HowToMoveOn() {

        Agent_Play("Explain");

        var L_Reg3TellUserHowToMoveOn1_Text = "When you are finished entering all your registration information,";
        Agent_Speak(L_Reg3TellUserHowToMoveOn1_Text);

        var curX;
        var curY;

        curX = g_AgentCharacter.Left;
        curY = g_AgentCharacter.Top;

        Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

        var L_Reg3TellUserHowToMoveOn2_Text = "Click the Next button to go to the next screen.";
        Agent_Speak(L_Reg3TellUserHowToMoveOn2_Text);

        Agent_MoveTo(curX, curY, kdwAgentMoveSpeed);

        Agent_Play("Blink");

}

function Agent_Register3PlayCheckBoxScript(id) {

        var elemMs;
        var elemOem;

        // Mark both check boxes as visited. We only want to
        // play this script once (for both boxes since they
        // are pretty much the same).

        elemMs = g.document.all("sharems");
        elemOem = g.document.all("shareoem");

        if (id == "sharems")
                elem = elemMs;
        else if (id == "shareoem")
                elem = elemOem;
        else
                return;

        // Move to the element

        if (g.document.dir == "rtl") 
			Agent_MoveToElement(elem, "TopCenterWidth", kdwAgentMoveSpeed);
		else
			Agent_MoveToElement(elem, "Left", kdwAgentMoveSpeed);

        // Generate the appropriate string

        L_Register3PlayCheckBoxScript1_Text = "Currently, the registration information on this screen is set to be sent both to Microsoft and the computer manufacturer.";
        L_Register3PlayCheckBoxScript2_Text = "Currently, the registration information on this screen is set to be sent to Microsoft, but not the computer manufacturer.";
        L_Register3PlayCheckBoxScript3_Text = "Currently, the registration information on this screen is set to be sent to the computer manufacturer but not Microsoft.";
        L_Register3PlayCheckBoxScript4_Text = "Currently, the registration information on this screen will not be sent to either Microsoft or the computer manufacturer.";

        var str;

        if (elemMs.checked && elemOem.checked)
                str = L_Register3PlayCheckBoxScript1_Text;
        else if (elemMs.checked && !elemOem.checked)
                str = L_Register3PlayCheckBoxScript2_Text;
        else if (!elemMs.checked && elemOem.checked)
                str = L_Register3PlayCheckBoxScript3_Text;
        else if (!elemMs.checked && !elemOem.checked)
                str = L_Register3PlayCheckBoxScript4_Text;

        // Play the script

        if (elemMs.checked || elemOem.checked)
                Agent_Play("Pleased");
        else
                Agent_Play("Sad");

        Agent_Speak(str);
        Agent_Play("Explain");

        var L_Register3PlayCheckBoxScript5_Text = "This information helps them to keep you apprised of product updates and other benefits to registered customers.";
        Agent_Speak(L_Register3PlayCheckBoxScript5_Text);

        Agent_Play("Blink");
        Agent_Play("Suggest");

        var L_Register3PlayCheckBoxScript6_Text = "If you want to change whether this information is sent,";
        Agent_Speak(L_Register3PlayCheckBoxScript6_Text);

        if (g.document.dir == "rtl")
			Agent_GestureAtElement(elem, "TopCenterWidth");
		else
			Agent_GestureAtElement(elem, "Left");

        var L_Register3PlayCheckBoxScript7_Text = "Just click on the boxes here.";
        Agent_Speak(L_Register3PlayCheckBoxScript7_Text);

        Agent_Play("RestPose");
        Agent_Play("Blink");
}

function Agent_Register3IsComplete() {

        // Page is complete if all required fields are non-empty
        // and all required visits have occurred.

        // Always check the current field first

        var strCurrent = g_strAgentLastFocusID;

        if (strCurrent == "") {
           
           if (IsFarEastLocale() && !IsKoreanLocale()) 
                strCurrent = "UserLastName";
           
           else 
                strCurrent = "UserFirstName";
           
        }

        var elem = g.document.all(strCurrent);

        if (null == elem)
                return null;

        switch (strCurrent) {

                case "UserFirstName":

                        if ((elem.value == "") && (g.document.all("UserMiddleName").value == ""))
                                return elem;

                        break;

                case "UserMiddleName":

                        if ((elem.value == "") && (g.document.all("UserFirstName").value == ""))
                                return elem;

                        break;

                case "UserLastName":
                case "UserAddress":
                case "UserCity":

                        if (elem.value == "")
							return elem;

                        break;

                case "UserStateTextBox":
					
						if ((elem.value == "") && (g.document.all("StateLabel").innerText.indexOf("*") >=0))
							return elem;

                        break;
					
                case "UserZipCode":
				
						if ((elem.value == "") && (g.document.all("LabelZip").innerText.indexOf("*") >=0))
							return elem;
							
						break;
						
				case "UserEmailAddress":
						
						if ((elem.value == "") && !g_bAgentRegister3ShortEmail ) {
							return elem;
						
                        }
                                                
                        break;
        }

        // Check to see if we are have a Far East locale (T. Chinese, S. Chinese,
        // Korean, Japanese) first to determine how we process the order of completion

        if (!IsFarEastLocale()) {

                // Not a Far East locale

                // Start with FirstName and work our way down

                elem = g.document.all("UserFirstName");

                if (elem.value == "") {
                        if (g.document.all("UserMiddleName").value == "")
                                return elem;
                }

                // NOTE: we don't need to check the middle name. If it's empty
                // and the first name is empty, we would have caught that above.
                // If the first name is not empty, we don't care about the middle
                // name.

                elem = g.document.all("UserMiddleName");

                if (elem.value == "") {
                        if (g.document.all("UserFirstName").value == "")
                                return elem;
                }

                // Last Name

                elem = g.document.all("UserLastName");

                if (elem.value == "")
                        return elem;

                // Address

                elem = g.document.all("UserAddress");

                if (elem.value == "")
                        return elem;

                // City

                elem = g.document.all("UserCity");

                if (elem.value == "")
                        return elem;

                // State

                elem = g.document.all("UserStateTextBox");

                if (elem.style.display != "none") {

                        if ((elem.value == "") && (g.document.all("StateLabel").innerText.indexOf("*") >=0))
                                return elem;
                
                }

                else {

                        elem = g.document.all("selUSState");

                        // NOTE: elem.style.visibility isn't always "visible"

                        if (elem.style.display != "none") {
                                if ((!g_bAgentRegister3VisitState) || (elem.options(elem.selectedIndex).text == "") )
                                        return elem;
                        }

                        else {

                                elem = g.document.all("selCAProvince");

                                if ((!g_bAgentRegister3VisitProvince)|| (elem.options(elem.selectedIndex).text == "") )
                                        return elem;
                        }
                }

                // Zip

                elem = g.document.all("UserZipCode");

                if ((elem.value == "") && (g.document.all("LabelZip").innerText.indexOf("*") >=0))
                        return elem;

                // Country

                elem = g.document.all("selCountry");

                if (!g_bAgentRegister3VisitCountry)
                        return elem;


                // Email

                elem = g.document.all("UserEmailAddress");

                if	(elem.value != "") {
					if ((elem.value.indexOf("@") < 0) || (elem.value.indexOf(".") < 0)) 
						return elem;
                }

                // Share MS

                if (!g_bAgentRegister3Privacy) {

                        // check to see if the checkboxes are visible

                        if (g.document.all("RegChkBxGrp").style.display != "none") {
                                g_bAgentRegister3Privacy = true;
                                return g.document.all("sharems");
                        }

                }

                // We're done

                return null;

        }

        // Otherwise this must be a Far East locale
        // so do the alternate ordering

        else
                return Agent_Reg3FarEastLocaleOrder();

}

function Agent_Reg3FarEastLocaleOrder() {

        // Start with LastName and work our way down

        // Last Name

        if(!IsKoreanLocale()) {
           elem = g.document.all("UserLastName");

           if (elem.value == "")
                return elem;
        }

        // First Name

        elem = g.document.all("UserFirstName");

        if (elem.value == "")
           return elem;


        // Country

        elem = g.document.all("selCountry");

        if (!g_bAgentRegister3VisitCountry)
                return elem;

        // State/Province text box

        elem = g.document.all("UserStateTextBox");

        if ((elem.style.visibility != "hidden") && (elem.style.display != "none")) {

				if ((elem.value == "") && (g.document.all("StateLabel").innerText.indexOf("*") >=0))
                        return elem;
        }

        else {

                elem = g.document.all("selUSState");

                // NOTE: elem.style.visibility isn't always "visible"

                if (elem.style.display != "none") {
                        if ((!g_bAgentRegister3VisitState) || (elem.options(elem.selectedIndex).text == "") )
                                return elem;
                }

		        else {

			        elem = g.document.all("selCAProvince");

				    if ((!g_bAgentRegister3VisitProvince) || (elem.options(elem.selectedIndex).text == "") )
                                return elem;
                }
                
        }

        // City

        elem = g.document.all("UserCity");

        if (elem.value == "")
                return elem;

        // Address

        elem = g.document.all("UserAddress");

        if (elem.value == "")
                return elem;

        // Zip

        elem = g.document.all("UserZipCode");

        if ((elem.value == "") && (g.document.all("LabelZip").innerText.indexOf("*") >=0))
                return elem;

        // Email

        elem = g.document.all("UserEmailAddress");

			if (elem.value != "") {
				if ((elem.value.indexOf("@") < 0) || (elem.value.indexOf(".") < 0)) 
					return elem;
            }

        // Share MS

        if (!g_bAgentRegister3Privacy) {

                // check to see if the checkboxes are visible

                if (g.document.all("RegChkBxGrp").style.display != "none") {
                        g_bAgentRegister3Privacy = true;
                        return g.document.all("sharems");
                }

        }

        // We're done

        return null;

}

function Agent_Register3EncourageInteraction(elem) {

        var bExplainDropDownArrow = false;

        // Is this element different than the element that
        // has focus?

        if (g_strAgentLastFocusID == "") {

                elem.focus();

                g_AgentCharacter.Activate(2);

                Agent_StopAll();
        }
        
        else if (g_strAgentLastFocusID != elem.id) {

                // If the specified element is next in the tab order,
                // tell the user to press the Tab key. Otherwise, tell
                // them to click the mouse.

                switch (elem.id) {
                        case "UserMiddleName":
                        case "UserLastName":
                        case "UserAddress":
                        case "UserAddress2":
                        case "UserCity":
                        case "UserStateTextBox":
                        case "UserEmailAddress":
								
								if (g.document.dir == "rtl")
									Agent_GestureAtElement(elem, "Left");
								
								else
		                            Agent_GestureAtElement(elem, "Right");

                                if (Agent_IsNextTabItem(g.document.all(g_strAgentLastFocusID), elem))
                                        Agent_Register3EncourageTabKey();
        
                                else
                                        Agent_Register3EncourageMouseClick();

                                if (elem.id == "UserEmailAddress")
                                        break;

                                return;


                        case "UserZipCode":
                        
								if (g.document.dir == "rtl") 
									Agent_GestureAtElement(elem, "Left");
								
								else
		                            Agent_GestureAtElement(elem, (IsFarEastLocale() ? "Right" : "TopRight"));

                                if (Agent_IsNextTabItem(g.document.all(g_strAgentLastFocusID), elem))
                                        Agent_Register3EncourageTabKey();
        
                                else
                                        Agent_Register3EncourageMouseClick();

                                if (elem.id == "UserEmailAddress")
                                        break;

                                return;

                        case "selUSState":
                        case "selCAProvince":
                        case "selCountry":

                                if (Agent_IsNextTabItem(g.document.all(g_strAgentLastFocusID), elem))
                                        bExplainDropDownArrow = true;

                                break;
                }
        }

        switch (elem.id) {
                case "UserFirstName":
                case "UserMiddleName":
                case "UserLastName":
                case "UserAddress":
                case "UserAddress2":
                case "UserCity":
                case "UserStateTextBox":
                case "selUSState":
                case "selCAProvince":
                case "selCountry":
                case "UserZipCode":
                case "UserEmailAddress":
                case "sharems":
                case "shareoem":

                        Agent_Register3PlayElementScript(elem);

                        if (bExplainDropDownArrow)
                                Agent_Register3DropDownArrowExplain();

                        break;
        
        }
        
}

function Agent_Register3EncourageTabKey() {

        var L_Register3EncourageTabKey1_Text = "Press the Tab key to move here.";
        Agent_Speak(L_Register3EncourageTabKey1_Text);
}

function Agent_Register3EncourageMouseClick() {

        var L_Register3EncourageMouseClick1_Text = "Move the mouse pointer here and click the left button.";
        Agent_Speak(L_Register3EncourageMouseClick1_Text);
}

function Agent_Register3DropDownArrowExplain() {

//  The code in this function was removed as it blocks the text box

//      Agent_Play("Think");

//      var L_Register3DropDownArrowExplain1_Text = "You can also press the Tab key to move here, and then use the Up and Down Arrow keys to change your selection.";
//      Agent_Think(L_Register3DropDownArrowExplain1_Text);

}

function Agent_Register3PlayElementScript(elem) {

        var str;
        var dir;

        switch (elem.id) {

                case "UserFirstName":
						if (g.document.dir == "rtl") 
							Agent_GestureAtElement(elem, "Left");
						else
							Agent_GestureAtElement(elem, "Right");

                        var L_Register3PlayElementScript1_Text = "In this box, type your first name.";
                        Agent_Speak(L_Register3PlayElementScript1_Text);

                        if (g.document.dir == "rtl") {
	                        Agent_Play("LookLeft");
		                    Agent_Play("LookLeftBlink");
			                Agent_Play("LookLefttReturn");
						
						}
						
				        else {
				            Agent_Play("LookRight");
					        Agent_Play("LookRightBlink");
						    Agent_Play("LookRightReturn");

						}
    
                        break;

                case "UserMiddleName":

                        if (g.document.dir == "rtl")
							Agent_GestureAtElement(elem, "Left");
						else 
							Agent_GestureAtElement(elem, "Right");

                        var L_Register3PlayElementScript3_Text = "This is where you type your middle name.";
                        Agent_Speak(L_Register3PlayElementScript3_Text);

                        break;

                case "UserLastName":

                        if (g.document.dir == "rtl")
							Agent_GestureAtElement(elem, "Left");
						else 
							Agent_GestureAtElement(elem, "Right");

                        var L_Register3PlayElementScript4_Text = "In this box, type your last name.";
                        Agent_Speak(L_Register3PlayElementScript4_Text);

                        break;

                case "UserAddress":

                        if (g.document.dir == "rtl")
							Agent_GestureAtElement(elem, "Left");
						else 
							Agent_GestureAtElement(elem, "Right");

                        var L_Register3PlayElementScript5_Text = "Type in your street address here.";
                        Agent_Speak(L_Register3PlayElementScript5_Text);

                        break;

                case "UserAddress2":

                        if (g.document.dir == "rtl")
							Agent_GestureAtElement(elem, "Left");
						else 
							Agent_GestureAtElement(elem, "Right");

                        Agent_Play("Think");

                        var L_Register3PlayElementScript6_Text = "If you need additional space for your address, enter it here. Otherwise, press the Tab key to move on.";
                        Agent_Speak(L_Register3PlayElementScript6_Text);

                        Agent_Play("RestPose");

                        break;

                case "UserCity":

                        if (g.document.dir == "rtl")
							Agent_GestureAtElement(elem, "Left");
						else 
							Agent_GestureAtElement(elem, "Right");

                        var L_Register3PlayElementScript7_Text = "Type the name of the city or town where you live here.";
                        Agent_Speak(L_Register3PlayElementScript7_Text);

                        break;

                case "UserStateTextBox":

                        if (g.document.dir == "rtl")
							Agent_GestureAtElement(elem, "Left");
						else 
							Agent_GestureAtElement(elem, "Right");

                        var L_Register3PlayElementScript8_Text = "Type in your state or province here.";
                        Agent_Speak(L_Register3PlayElementScript8_Text);

                        break;

                case "selUSState":
                case "selCAProvince":
                case "selCountry":
						
						if (g.document.dir == "rtl")
							dir = "Left"
						else
							dir = "Right";

                        Agent_MoveToElement(elem, dir);
                        
                        Agent_Play("Explain");

                        if (elem.id == "selUSState") {
                                var L_Register3PlayElementScript91_Text = "You need to select your state.";
                                Agent_Speak(L_Register3PlayElementScript91_Text);

                                Agent_GestureAtElement(elem, dir);

                                var L_Register3PlayElementScript92_Text = "To display the list of states, click the downward pointing arrow button with your mouse.";
                                Agent_Speak(L_Register3PlayElementScript92_Text);

                        }

                        else if (elem.id == "selCAProvince") {
                                var L_Register3PlayElementScript93_Text = "You need to select your province.";
                                Agent_Speak(L_Register3PlayElementScript93_Text);

                                Agent_GestureAtElement(elem, dir);

                                var L_Register3PlayElementScript94_Text = "To display the list of provinces, click the downward pointing arrow button with your mouse.";
                                Agent_Speak(L_Register3PlayElementScript94_Text);

                        }

                        else {
                                var L_Register3PlayElementScript95_Text = "You need to select your country or region, click the downward pointing arrow button with your mouse.";
                                Agent_Speak(L_Register3PlayElementScript95_Text);

                                Agent_GestureAtElement(elem, dir);

                                var L_Register3PlayElementScript96_Text = "To display the list of countries and regions, click the downward pointing arrow button with your mouse.";
                                Agent_Speak(L_Register3PlayElementScript96_Text);

                        }

                        Agent_Play("Explain");

                        var L_Register3PlayElementScript11_Text = "Then, make a selection by clicking your state.";
                        var L_Register3PlayElementScript12_Text = "Then, make a selection by clicking your province.";
                        var L_Register3PlayElementScript13_Text = "Then, make a selection by clicking your country or region.";

                        if (elem.id == "selUSState")
                                str = L_Register3PlayElementScript11_Text;
                        else if (elem.id == "selCAProvince")
                                str = L_Register3PlayElementScript12_Text;
                        else
                                str = L_Register3PlayElementScript13_Text;

                        Agent_Speak(str);

                        break;

                case "UserZipCode":
						
						if (g.document.dir == "rtl")
							Agent_GestureAtElement(elem, "Left");
						else
							Agent_GestureAtElement(elem, (IsFarEastLocale() ? "Right" : "TopRight"));

                        var L_Register3PlayElementScript14_Text = "Enter your zip or postal code here.";
                        Agent_Speak(L_Register3PlayElementScript14_Text);

                        break;

                case "UserEmailAddress":

                        if (elem.value == "") {

							if (g.document.dir == "rtl") 
								Agent_GestureAtElement(elem, "Left");
		
							else
								Agent_GestureAtElement(elem, "Right");

                            var L_Register3PlayElementScript15_Text = "Your e-mail address is optional, but is our preferred method of contacting you.";
                            Agent_Speak(L_Register3PlayElementScript15_Text);
							
							g_bAgentRegister3ShortEmail = true;
							
							Agent_Play("Explain");
							
                            var L_Register3PlayElementScript16_Text = "If you don't have an e-mail address, leave this box blank.";
                            Agent_Speak(L_Register3PlayElementScript16_Text);
							
							Agent_Play("Blink");
							                             
                        }
                        
                        else if ((elem.value.indexOf("@") < 0) || (elem.value.indexOf(".") < 0)) {

	                       if (g_strAgentLastFocusID == "UserEmailAddress") {

								Agent_Play("Decline");
								
								var L_Register3PlayElementScript17_Text = "I'm sorry, this doesn't look like a valid e-mail address.";
								Agent_Speak(L_Register3PlayElementScript17_Text);

								Agent_ExplainEmailAddress();
								
								if (g.document.dir == "rtl")
									Agent_GestureAtElement(elem, "Left");
								
								else
									Agent_GestureAtElement(elem, "Right");
                                        
								Agent_Play("Alert");
                                        
								var L_Register3PlayElementScript18_Text = "If you don't have an e-mail address, leave this field blank.";
								Agent_Speak(L_Register3PlayElementScript18_Text);
										
								Agent_Play("Blink");
								
                            }
                                
                        }

                        break;

                case "sharems":
                case "shareoem":
                        if (g.document.all("RegChkBxGrp").style.display != "none") {
                                Agent_Register3PlayCheckBoxScript(elem.id);
                                return;
                        }

                        else {
                                Agent_EncourageNextButton();
                        }

        
        
	}
        Agent_Play("Blink");

}
function Agent_ExplainEmailAddress() {

        Agent_Play("Explain");

        var L_ExplainEmailAddress1_Text = "An e-mail address typically has two parts.";
        Agent_Speak(L_ExplainEmailAddress1_Text);

        Agent_Play("Blink");

        var L_ExplainEmailAddress2_Text = "The first part is the account name, which is followed by the @ symbol. The second part is the domain name.";
        Agent_Speak(L_ExplainEmailAddress2_Text);

        Agent_Play("Think");

        var L_ExplainEmailAddress3_Text = "For example, an email address might look like this: %s";
        var re = /%s/i;
        var strEmail = "\\map=\"\"=\"greatcustomer@msn.com\"\\";

        Agent_Speak(L_ExplainEmailAddress3_Text.replace(re, strEmail) + "\\pau=2000\\");

        Agent_Play("RestPose");
}

function Agent_OnRegister3Command_AboutChanging() {

        var bUseFirstName = true;
        var curX;
        var curY;

        Agent_StopAll();

        curX = g_AgentCharacter.Left;
        curY = g_AgentCharacter.Top;

        if (g_strAgentLastFocusID != "") {
                if (g.document.all(g_strAgentLastFocusID).type == "text")
                        bUseFirstName = false;
        }

        if (!bUseFirstName) {

                if ( (IsFarEastLocale()) && (g_strAgentLastFocusID == "UserStateTextBox"))
                    Agent_GestureAtElement(g.document.all(g_strAgentLastFocusID), "TopRight");
                
                else {
					if (g.document.dir == "rtl") 
                        Agent_GestureAtElement(g.document.all(g_strAgentLastFocusID), "Left");
				
					else
						Agent_GestureAtElement(g.document.all(g_strAgentLastFocusID), "Right");
				
				}
				
		}
        
        else {
                if (g.document.dir == "rtl")
					Agent_GestureAtElement(g.document.all("UserFirstName"), "Left");
		
				else
					Agent_GestureAtElement(g.document.all("UserFirstName"), "Right");
		
		}
		
        var L_AboutChangingRegister31_Text = "In the boxes like this one, you can change the information by clicking the box with your mouse.";
        Agent_Speak(L_AboutChangingRegister31_Text);

        Agent_Play("Think");

        var L_AboutChangingRegister32_Text = "When you click, you should see a blinking vertical line appear in the box.";
        Agent_Speak(L_AboutChangingRegister32_Text);

        Agent_Play("Explain");

        var L_AboutChangingRegister33_Text = "That's called the insertion point.";
        Agent_Speak(L_AboutChangingRegister33_Text);

        Agent_Play("Blink");

        var L_AboutChangingRegister34_Text = "Whatever you type is entered at the insertion point.";
        Agent_Speak(L_AboutChangingRegister34_Text);

        Agent_Play("Suggest");

        var L_AboutChangingRegister35_Text = "You can move the insertion point in the text box by pressing the Left or Right Arrow keys on your keyboard.";
        Agent_Speak(L_AboutChangingRegister35_Text);

        Agent_Play("Explain");

        var L_AboutChangingRegister36_Text = "Pressing the Delete key will delete the character after the insertion point.";
        Agent_Speak(L_AboutChangingRegister36_Text);

        Agent_Play("Think");

        var L_AboutChangingRegister37_Text = "And pressing the Backspace key deletes the character before the insertion point.";
        Agent_Speak(L_AboutChangingRegister37_Text);

        if (!bUseFirstName) {
		
			if (g.document.dir == "rtl")
				Agent_GestureAtElement(g.document.all(g_strAgentLastFocusID), "Left");
			else
                Agent_GestureAtElement(g.document.all(g_strAgentLastFocusID), "Right");
		}
		
        else {
			
			if (g.document.dir == "rtl")
				Agent_GestureAtElement(g.document.all("UserFirstName"), "Left");
			
			else
                Agent_GestureAtElement(g.document.all("UserFirstName"), "Right");
		
		}
		
        var L_AboutChangingRegister38_Text = "That's all there is to changing these boxes.";
        Agent_Speak(L_AboutChangingRegister38_Text);
        
        // removed the former Else code for setting country alignment as TopRight
        // per bug 126010, ordering change of text boxes
		
		if (g.document.dir == "rtl")
			Agent_GestureAtElement(g.document.all("selCountry"), "Left");
		
		else
			Agent_GestureAtElement(g.document.all("selCountry"), "Right");

        var L_AboutChangingRegister39_Text = "In the boxes like this one, you click the downward pointing arrow with your mouse.";
        Agent_Speak(L_AboutChangingRegister39_Text);

        Agent_Play("Blink");

        var L_AboutChangingRegister310_Text = "That will display a list of choices.";
        Agent_Speak(L_AboutChangingRegister310_Text);

        Agent_Play("Explain");

        var L_AboutChangingRegister311_Text = "You make your selection by clicking on one of the choices.";
        Agent_Speak(L_AboutChangingRegister311_Text);

        //  Check to see if the check boxes are visible
        //  If they are talk about them

        if (g.document.all("RegChkBxGrp").style.display != "none") {

                if (g.document.dir == "rtl") 
					Agent_GestureAtElement(g.document.all("sharems"), "TopCenterWidth");
				else
					Agent_GestureAtElement(g.document.all("sharems"), "Left");

                var L_AboutChangingRegister312_Text = "Changing one of these options is simple, just click the box with your mouse.";
                Agent_Speak(L_AboutChangingRegister312_Text);

        }

		Agent_Play("Blink");
        Agent_MoveTo(curX, curY, kdwAgentMoveSpeed);
}

function Agent_OnRegister3Command_AboutSharing() {

        Agent_StopAll();

        // Check to see if the check boxes are displayed
        if (g.document.all("RegChkBxGrp").style.display != "none") {

                //They are visible so tell the user about them

                var elem = g.document.all("sharems");

                if (g.document.dir == "rtl") 
					Agent_GestureAtElement(elem,"TopCenterWidth");
				else
					Agent_GestureAtElement(elem,"Left");

                var L_AboutSharing1_Text = "When you check these options you choose to share your registration information with Microsoft and with your computer's manufacturer.";
                Agent_Speak(L_AboutSharing1_Text);

                Agent_Play("RestPose");

                var L_AboutSharing2_Text = "To learn more about Microsoft's or your computer manufacturer's privacy policy,";
                Agent_Speak(L_AboutSharing2_Text);

                if (g.document.dir == "rtl")
	                Agent_GestureAtElement(elem, "TopCenterWidth");
				
				else
		            Agent_GestureAtElement(elem, "Left");

                var L_AboutSharing3_Text = "Click the link in this sentence labeled Privacy Policy.";
                Agent_Speak(L_AboutSharing3_Text);

                Agent_Play("Blink");

        }

        // Check to see if the Microsoft privacy link is visible
        // This should be exclusive to the check boxes, i.e. when PostToOEM = 0

        else if (g.document.all("MSPrivatePolicyLink").style.display != "none") {

                //      The MS privacy link is visible

                if (g.document.dir == "rtl")
					Agent_MoveToElement(g.document.all("MSPrivatePolicyLink"), "TopLeft");
				
				else
					Agent_MoveToElement(g.document.all("MSPrivatePolicyLink"), "Left");

                Agent_Play("Explain");

                var L_AboutSharing4_Text = "To learn more about the benefits of sharing your personal information with Microsoft,";
                Agent_Speak(L_AboutSharing4_Text);

                if (g.document.dir == "rtl")
					Agent_GestureAtElement(g.document.all("MSPrivatePolicyLink"), "TopLeft");
					
				else
					Agent_GestureAtElement(g.document.all("MSPrivatePolicyLink"), "Left");

                var L_AboutSharing5_Text = "Click the link in this sentence labeled Privacy Policy.";
                Agent_Speak(L_AboutSharing5_Text);

                Agent_Play("Blink");
                
				Agent_MoveToElement(document.all("AssistImg"),"BottomCenterWidthExactBottom");


        }

}

// --------------- MSPrivacy Page (prvcyms.htm)Scripts ----------------//

function Agent_PrivacyMSAddCommands() {

        var L_PrivacyMSMenuCommand1_Text = "Tell me what to do &next";
        var L_PrivacyMSMenuCommand2_Text = "Tell me about this &screen";
        var L_PrivacyMSMenuCommand3_Text = "Tell me how to &move to the next screen";

        // NOTE NOTE NOTE!!! The command name (i.e. the first parameter)
        // MUST be equal to the name of the function that handles the
        // command.

        g_AgentCharacter.Commands.Add("Agent_OnPrivacyMSTellMeWhatToDoNext", L_PrivacyMSMenuCommand1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnPrivacyMSTellMeAboutThisScreen", L_PrivacyMSMenuCommand2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnPrivacyMSTellMeHowToMoveToNextScreen", L_PrivacyMSMenuCommand3_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_PrivacyMSIntro() {
        // no code for now
}

function Agent_OnPrivacyMSTellMeWhatToDoNext() {

        Agent_GestureAtElement(g.document.all("privtext"), "LeftCenter");

        var L_PrivacyMSTellMeWhatToDoNext1_Text = "To see more of the privacy statement, click in this box.";
        Agent_Speak(L_PrivacyMSTellMeWhatToDoNext1_Text);

        if (g.document.dir == "rtl")
			Agent_Play("Explain");
		else 
			Agent_GestureAtElement(g.document.all("privtext"), "Right");

        var L_PrivacyMSTellMeWhatToDoNext2_Text = "Then use the up and down arrow buttons here to scroll through the privacy statement.";
        Agent_Speak(L_PrivacyMSTellMeWhatToDoNext2_Text);

        Agent_Play("RestPose");

        var L_PrivacyMSTellMeWhatToDoNext3_Text = "You can also use the Page Down and Page Up keys on your keyboard to move through the text.";
        Agent_Speak(L_PrivacyMSTellMeWhatToDoNext3_Text);

        Agent_Play("Explain");

        var L_PrivacyMSTellMeWhatToDoNext4_Text = "When you are done reading the privacy statement, click the Back button to return to the previous registration screen.";
        Agent_Speak(L_PrivacyMSTellMeWhatToDoNext4_Text);

        Agent_Play("Blink");

}

function Agent_OnPrivacyMSTellMeAboutThisScreen() {

        Agent_Play("Explain");

        var L_PrivacyMSTellMeAboutThisScreen1_Text = "This screen displays Microsoft's privacy statement.";
        Agent_Speak(L_PrivacyMSTellMeAboutThisScreen1_Text);

        Agent_Play("Pleased");

        var L_PrivacyMSTellMeAboutThisScreen2_Text = "You can read through the text here,";
        Agent_Speak(L_PrivacyMSTellMeAboutThisScreen2_Text);

        Agent_Play("Think");

        var L_PrivacyMSTellMeAboutThisScreen3_Text = "Then click the Back button to return to the previous registration screen.";
        Agent_Speak(L_PrivacyMSTellMeAboutThisScreen3_Text);

        Agent_Play("Blink");

}

function Agent_OnPrivacyMSTellMeHowToMoveToNextScreen() {

        Agent_GestureAtElement(g.btnBack, "TopCenterWidth");

        var L_PrivacyMSTellMeHowToMoveToNextScreen1_Text = "Just click the Back button to return to the previous registration screen.";
        Agent_Speak(L_PrivacyMSTellMeHowToMoveToNextScreen1_Text);

        Agent_Play("Blink");

}

// --------------------- RefDial Page (drdyref.htm) Scripts ------------------------//

function Agent_RefDialAddCommands() {

        var L_RefDialAddCommands1_Text = "Tell me what to do &next";
        var L_RefDialAddCommands2_Text = "Tell me about this &screen";
        var L_RefDialAddCommands3_Text = "Tell me how to &move to the next screen";

        g_AgentCharacter.Commands.Add("Agent_RefDialCommand_WhatToDoNext", L_RefDialAddCommands1_Text);
        g_AgentCharacter.Commands.Add("Agent_RefDialCommand_AboutThisStep", L_RefDialAddCommands2_Text);
        g_AgentCharacter.Commands.Add("Agent_RefDialCommand_HowToMoveOn", L_RefDialAddCommands3_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_RefDialIntro() {

}

function Agent_RefDialCommand_WhatToDoNext() {

        switch (g_strAgentLastFocusID) {

                case "selCountry":

                        var elem = g.document.all(g_strAgentLastFocusID);

                        Agent_GestureAtElement(elem,"Left");

                        var L_RefDialWhatToDoNext1_Text = "Select the country or region where you are now, from this list.";
                        Agent_Speak(L_RefDialWhatToDoNext1_Text);

                        Agent_Play("Blink");

                        var L_RefDialWhatToDoNext2_Text = "To view the list,";
                        Agent_Speak(L_RefDialWhatToDoNext2_Text);

                        Agent_GestureAtElement(elem,"Right");

                        var L_RefDialWhatToDoNext3_Text = "Click the down arrow,";
                        Agent_Speak(L_RefDialWhatToDoNext3_Text);

                        Agent_Play("RestPose");

                        var L_RefDialWhatToDoNext4_Text = "Or, press the Alt + Down Arrow keys.";
                        Agent_Speak(L_RefDialWhatToDoNext4_Text);

                        Agent_Play("Explain");

                        var L_RefDialWhatToDoNext5_Text = "Then click your selection in the list.";
                        Agent_Speak(L_RefDialWhatToDoNext5_Text);

                        Agent_Play("Blink");

                        break;

                case "edtAreaCode":

                        // Check to see if area code has a value

                        if (g.document.all(g_strAgentLastFocusID).value == "") {

                                // It doesn't have a value
                                // so point at it and tell the user to enter a value

                                Agent_GestureAtElement(g.document.all(g_strAgentLastFocusID),"Left");

                                var L_RefDialWhatToDoNext6_Text = "Type in your area code here.";
                                Agent_Speak(L_RefDialWhatToDoNext6_Text);

                                Agent_Play("Blink");

                        }

                        // Area code has a value

                        else {

                                //Check to see if the touch tone option is visible

                                if (g.document.all("PulseToneDialing").style.visibility != "hidden") {

                                        // Touch tone option is visible
                                        // so tell user to check that option

                                        Agent_GestureAtElement(g.document.all("PulseToneDialing"), "Left");

                                        var L_RefDialWhatToDoNext7_Text = "Check your touch tone service option.";
                                        Agent_Speak(L_RefDialWhatToDoNext7_Text);

                                }

                                // Touch tone dialing option is not visible
                                // and area code has a value

                                else {

                                        // Tell the user the click the Next button

                                        Agent_Play("Think");

                                        var L_RefDialWhatToDoNext8_Text = "Click the Next button to begin dialing.";
                                        Agent_Speak(L_RefDialWhatToDoNext8_Text);

                                        Agent_Play("Blink");

                                }

                        }

                        break;

                case "radioTouchToneYes":
                case "radioTouchToneNo":

                        if (g.document.all("radioTouchToneYes").checked) {

                                Agent_Play("Explain");

                                var L_RefDialWhatToDoNext9_Text = "Your phone settings are currently set to indicate that you have touch tone service.";
                                Agent_Speak(L_RefDialWhatToDoNext9_Text);

                                Agent_Play("Decline");

                                var L_RefDialWhatToDoNext10_Text = "If this is not correct, click No.";
                                Agent_Speak(L_RefDialWhatToDoNext10_Text);

                        }

                        else if (g.document.all("radioTouchToneNo").checked) {

                                Agent_Play("Explain");

                                var L_RefDialWhatToDoNext11_Text = "Your phone settings are currently set to indicate that you do not have touch tone service.";
                                Agent_Speak(L_RefDialWhatToDoNext11_Text);

                                Agent_Play("Explain");

                                var L_RefDialWhatToDoNext12_Text = "If this is not correct, click Yes.";
                                Agent_Speak(L_RefDialWhatToDoNext12_Text);

                        }

                        Agent_Play("Blink");

                        break;

                // if the focus on the radio buttons or elsewhere

                default:

                        // check to see if region/area code controls are visible

                        if (g.document.all("drdyref_ctrl1").style.visibility != "hidden") {

                                // They are visible
                                // so check to see if the area code has a value

                                if (g.document.all("edtAreaCode").value == "") {

                                        // area code is empty
                                        // so tell user to fill it

                                        Agent_GestureAtElement(g.document.all("edtAreaCode"),"Left");

                                        var L_RefDialWhatToDoNext13_Text = "Click this text box and type your area code.";
                                        Agent_Speak(L_RefDialWhatToDoNext13_Text);

                                        Agent_Play("Blink");

                                        break;
                                }

                                else {

                                Agent_Play("Explain");

                                var L_RefDialWhatToDoNext14_Text = "If you are satisfied with the settings for your options on this screen,";
                                Agent_Speak(L_RefDialWhatToDoNext14_Text);

                                Agent_Play("RestPose");

                                var L_RefDialWhatToDoNext15_Text = "And you are ready to have Windows dial the phone number,";
                                Agent_Speak(L_RefDialWhatToDoNext15_Text);

                                }

                        }

                        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

                        var L_RefDialWhatToDoNext16_Text = "Click the Next button to begin dialing.";
                        Agent_Speak(L_RefDialWhatToDoNext16_Text);

                        break;

        }

}

function Agent_RefDialCommand_AboutThisStep() {

        Agent_Play("Explain");

        var L_RefDialAboutThisStep1_Text = "At this point, Windows needs to make a phone call.";
        Agent_Speak(L_RefDialAboutThisStep1_Text);

        Agent_Play("Pleased");

        var L_RefDialAboutThisStep2_Text = "This will enable you to use your existing Internet account on this computer.";
        Agent_Speak(L_RefDialAboutThisStep2_Text);

        var RegionOptions = g.document.all("selCountry");
        var PulseToneOption = g.document.all("PulseToneDialing");

        if (g.document.all("drdyref_ctrl1").style.visibility != "hidden") {

                Agent_MoveToElement(RegionOptions,"Left");

                Agent_Play("Explain");

                var L_RefDialAboutThisStep3_Text = "Options on this page determine how the call will be made.";
                Agent_Speak(L_RefDialAboutThisStep3_Text);

                Agent_GestureAtElement(RegionOptions,"Left");

                var L_RefDialAboutThisStep4_Text = "Your country or region must be set here,";
                Agent_Speak(L_RefDialAboutThisStep4_Text);

                Agent_GestureAtElement(g.document.all("edtAreaCode"),"Left");

                var L_RefDialAboutThisStep5_Text = "And your area code must be entered here.";
                Agent_Speak(L_RefDialAboutThisStep5_Text);

        }

        // Check to see if the touch tone option is visible

        if (PulseToneOption.style.visibility !="hidden") {

                Agent_GestureAtElement(PulseToneOption, "Left");

                var L_RefDialAboutThisStep6_Text = "Your setting here indicates whether you have touch tone service.";
                Agent_Speak(L_RefDialAboutThisStep6_Text);

        }
        Agent_Play("Explain");

        var L_RefDialAboutThisStep7_Text = "When you are ready to proceed,";
        Agent_Speak(L_RefDialAboutThisStep7_Text);

        Agent_Play("Pleased");

        var L_RefDialAboutThisStep8_Text = "Just click the Next button.";
        Agent_Speak(L_RefDialAboutThisStep8_Text);

        Agent_Play("Blink");

}

function Agent_RefDialCommand_HowToMoveOn() {

        if (g.document.all("drdyref_ctrl1").style.visibility != "hidden") {

                var AreaCodeOption = g.document.all("edtAreaCode");

                Agent_GestureAtElement(g.document.all("selCountry"),"Left");

                var L_RefDialHowToMoveOn1_Text = "If you have selected your country or region setting,";
                Agent_Speak(L_RefDialHowToMoveOn1_Text);


                Agent_GestureAtElement(AreaCodeOption,"Left");

                var L_RefDialHowToMoveOn2_Text = "And entered your area code here,";
                Agent_Speak(L_RefDialHowToMoveOn2_Text);

        }

        if (g.document.all("PulseToneDialing").style.visibility != "hidden") {

                Agent_GestureAtElement(g.document.all("PulseToneDialing"), "Left");

                var L_RefDialHowToMoveOn3_Text = "Check to make sure your touch tone service setting is correct.";
                Agent_Speak(L_RefDialHowToMoveOn3_Text);

        }

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_RefDialHowToMoveOn4_Text = "You can begin dialing by clicking the Next button.";
        Agent_Speak(L_RefDialHowToMoveOn4_Text);

        Agent_Play("Think");

        var L_RefDialHowToMoveOn5_Text = "Or, if you want to skip this dialing step,";
        Agent_Speak(L_RefDialHowToMoveOn5_Text);

        Agent_Play("RestPose");

        var L_RefDialHowToMoveOn6_Text = "Just click the Skip button.";
        Agent_Speak(L_RefDialHowToMoveOn6_Text);

        Agent_Play("Blink");

}

function Agent_OnRefDialGotFocus(elem) {

        Agent_StopAll();

        if (elem.id == "radioTouchToneYes" || elem.id == "radioTouchToneNo") {

                var dir = "Right";

                Agent_MoveToElement(g.document.all("Tapi_TOUCHTONE_NO"), dir, 0);

                Agent_StartLookingAtElement(g.document.all("Tapi_TOUCHTONE_NO"), "Look" + dir);

        }

        else {
                var dir = "Left";

                Agent_MoveToElement(elem, dir, 0);

                Agent_StartLookingAtElement(elem, "Look" + dir);
        }

}

function Agent_OnRefDialKeyDown(elem, keyCode) {

	switch (elem.id) {
		case "selCountry":
		case "edtAreaCode":
        case "PulseToneDialing":
        case "radioTouchToneYes":
        case "radioTouchToneNo":

			// Is it the Tab (or Shift-Tab) key?

			if (keyCode == 9) {

                // We don't want to start looking in this case
                // because we'll wind up looking at the wrong
                // thing. We will get a GotFocus event as a result
                // of the tab key which will move us along.

                return;
			}

			if (!Agent_IsLooking()) {

                Agent_StopAll();

                Agent_MoveToElement(elem, "Left", 0);
                Agent_StartLookingAtElement(elem, "LookLeft");
			}
        
			else {

                // We're already looking at it, just keep at it

                Agent_KeepLooking();
			}
			
			break;
	
		default:
			return;
	}
}

function Agent_OnRefDialElementClick(elem) {

        var dir = "Left";

        Agent_MoveToElement(elem, dir, 0);

        Agent_StartLookingAtElement(elem, "Look" + dir);

}

// --------------------- RefDialing Page (refdial.htm) Scripts ------------------------//

function Agent_RefDialingAddCommands() {

	var L_RefDialingAddCommands1_Text = "Tell me what to do &next";
	var L_RefDialingAddCommands2_Text = "Tell me about this &screen";
	var L_RefDialingAddCommands3_Text = "Tell me how to &move to the next screen";
	
	g_AgentCharacter.Commands.Add("Agent_RefDialingCommand_WhatToDoNext", L_RefDialingAddCommands1_Text);	
	g_AgentCharacter.Commands.Add("Agent_RefDialingCommand_AboutThisStep", L_RefDialingAddCommands2_Text);
	g_AgentCharacter.Commands.Add("Agent_RefDialingCommand_HowToMoveOn", L_RefDialingAddCommands3_Text);

	Agent_AddAssistantanceCommand();

}

function Agent_RefDialingIntro() {

}
	
function Agent_RefDialingCommand_WhatToDoNext() {
		
	Agent_Play("Explain");
	
	var L_RefDialingWhatToDoNext1_Text = "Please wait while Windows connects you to the Microsoft Referral Service.";
	Agent_Speak(L_RefDialingWhatToDoNext1_Text);
				
	Agent_Play("Blink");
			
}

function Agent_RefDialingCommand_AboutThisStep() {

	Agent_Play("Pleased");

	var L_RefDialingAboutThisStep1_Text = "Windows is connecting you to the Microsoft Referral Service to retrieve a list of the Internet service providers available in your area.";
	Agent_Speak(L_RefDialingAboutThisStep1_Text);
	
	Agent_Play("Explain");
	
	var L_RefDialingAboutThisStep2_Text = "Please wait...";
	Agent_Speak(L_RefDialingAboutThisStep2_Text);
	
	Agent_Play("Think");
	
	var L_RefDialingAboutThisStep3_Text = "Or if you prefer, you can skip this step or go back to the previous screen.";
	Agent_Speak(L_RefDialingAboutThisStep3_Text);

	Agent_Play("Blink");
	
}

function Agent_RefDialingCommand_HowToMoveOn() {

	Agent_Play("Explain");
	
	var L_RefDialingHowToMoveOn1_Text = "Once Windows has connected to the Microsoft Referral Service, it will automatically move to the next screen.";
	Agent_Speak(L_RefDialingHowToMoveOn1_Text);		
			
	Agent_GestureAtElement(g.btnSkip,"TopCenterWidth");

	var L_RefDialingHowToMoveOn2_Text = "However, if you want to skip this step, click the Skip button.";
	Agent_Speak(L_RefDialingHowToMoveOn2_Text);		
			
	Agent_Play("Blink");
	
}

// --------------------- RegDial Page (regdial.htm) Scripts ------------------------//

function Agent_RegDialAddCommands() {

	var L_RegDialAddCommands1_Text = "Tell me what to do &next";
	var L_RegDialAddCommands2_Text = "Tell me about this &screen";
	var L_RegDialAddCommands3_Text = "Tell me how to &move to the next screen";
	
	g_AgentCharacter.Commands.Add("Agent_RegDialCommand_WhatToDoNext", L_RegDialAddCommands1_Text);	
	g_AgentCharacter.Commands.Add("Agent_RegDialCommand_AboutThisStep", L_RegDialAddCommands2_Text);
	g_AgentCharacter.Commands.Add("Agent_RegDialCommand_HowToMoveOn", L_RegDialAddCommands3_Text);

	Agent_AddAssistantanceCommand();

}

function Agent_RegDialIntro() {

}
	
function Agent_RegDialCommand_WhatToDoNext() {
		
	Agent_Play("Explain");
	
	var L_RegDialWhatToDoNext1_Text = "Please wait while Windows connects to the registration service.";
	Agent_Speak(L_RegDialWhatToDoNext1_Text);
				
	Agent_Play("Blink");
			
}

function Agent_RegDialCommand_AboutThisStep() {

	Agent_Play("Pleased");

	var L_RegDialAboutThisStep1_Text = "Windows is using your computer to make a phone call to connect to the registration service.";
	Agent_Speak(L_RegDialAboutThisStep1_Text);
	
	Agent_Play("Explain");
	
	var L_RegDialAboutThisStep2_Text = "Please wait...";
	Agent_Speak(L_RegDialAboutThisStep2_Text);
	
	Agent_Play("Think");
	
	var L_RegDialAboutThisStep3_Text = "Or if you prefer, you can skip this step,";
	Agent_Speak(L_RegDialAboutThisStep3_Text);
	
	Agent_Play("RestPose");
	
	var L_RegDialAboutThisStep4_Text = "Or go back to the previous screen.";
	Agent_Speak(L_RegDialAboutThisStep4_Text);

	Agent_Play("Blink");	
}

function Agent_RegDialCommand_HowToMoveOn() {

	Agent_Play("Explain");
	
	var L_RegDialHowToMoveOn1_Text = "Once Windows has connected, it will automatically move to the next screen.";
	Agent_Speak(L_RegDialHowToMoveOn1_Text);		
			
	Agent_GestureAtElement(g.btnSkip,"TopCenterWidth");

	var L_RegDialHowToMoveOn2_Text = "However, if you want to skip this step, click the Skip button.";
	Agent_Speak(L_RegDialHowToMoveOn2_Text);		
			
	Agent_Play("Blink");
	
}

// --------------------- MigDial Page (drdymig.htm) Scripts ------------------------//

function Agent_MigDialAddCommands() {

        var L_MigDialAddCommands1_Text = "Tell me what to do &next";
        var L_MigDialAddCommands2_Text = "Tell me about this &screen";
        var L_MigDialAddCommands3_Text = "Tell me how to &move to the next screen";

        g_AgentCharacter.Commands.Add("Agent_MigDialCommand_WhatToDoNext", L_MigDialAddCommands1_Text);
        g_AgentCharacter.Commands.Add("Agent_MigDialCommand_AboutThisStep", L_MigDialAddCommands2_Text);
        g_AgentCharacter.Commands.Add("Agent_MigDialCommand_HowToMoveOn", L_MigDialAddCommands3_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_MigDialIntro() {

}

function Agent_MigDialCommand_WhatToDoNext() {

        switch (g_strAgentLastFocusID) {

                case "selCountry":

                        var elem = g.document.all(g_strAgentLastFocusID);

                        Agent_GestureAtElement(elem,"Left");

                        var L_MigDialWhatToDoNext1_Text = "Select the country or region where you are now, from this list.";
                        Agent_Speak(L_MigDialWhatToDoNext1_Text);

                        Agent_Play("Blink");

                        var L_MigDialWhatToDoNext2_Text = "To view the list,";
                        Agent_Speak(L_MigDialWhatToDoNext2_Text);

                        Agent_GestureAtElement(elem,"Right");

                        var L_MigDialWhatToDoNext3_Text = "Click the down arrow,";
                        Agent_Speak(L_MigDialWhatToDoNext3_Text);

                        Agent_Play("RestPose");

                        var L_MigDialWhatToDoNext4_Text = "Or, press the Alt + Down Arrow keys.";
                        Agent_Speak(L_MigDialWhatToDoNext4_Text);

                        Agent_Play("Explain");

                        var L_MigDialWhatToDoNext5_Text = "Then click your selection in the list.";
                        Agent_Speak(L_MigDialWhatToDoNext5_Text);

                        Agent_Play("Blink");

                        break;

                case "edtAreaCode":

                        // Check to see if area code has a value

                        if (g.document.all(g_strAgentLastFocusID).value == "") {

                                // It doesn't have a value
                                // so point at it and tell the user to enter a value

                                Agent_GestureAtElement(g.document.all(g_strAgentLastFocusID),"Left");

                                var L_MigDialWhatToDoNext6_Text = "Type in your area code here.";
                                Agent_Speak(L_MigDialWhatToDoNext6_Text);

                                Agent_Play("Blink");

                        }

                        // Area code has a value

                        else {

                                //Check to see if the touch tone option is visible

                                if (g.document.all("PulseToneDialing").style.visibility != "hidden") {

                                        // Touch tone option is visible
                                        // so tell user to check that option

                                        Agent_GestureAtElement(g.document.all("PulseToneDialing"), "Left");

                                        var L_MigDialWhatToDoNext7_Text = "Check your touch tone service option.";
                                        Agent_Speak(L_MigDialWhatToDoNext7_Text);

                                }

                                // Touch tone dialing option is not visible
                                // and area code has a value

                                else {

                                        // Tell the user the click the Next button

                                        Agent_Play("Think");

                                        var L_MigDialWhatToDoNext8_Text = "Click the Next button to begin dialing.";
                                        Agent_Speak(L_MigDialWhatToDoNext8_Text);

                                        Agent_Play("Blink");

                                }

                        }

                        break;

                case "radioTouchToneYes":
                case "radioTouchToneNo":

                        if (g.document.all("radioTouchToneYes").checked) {

                                Agent_Play("Explain");

                                var L_MigDialWhatToDoNext9_Text = "Your phone settings are currently set to indicate that you have touch tone service.";
                                Agent_Speak(L_MigDialWhatToDoNext9_Text);

                                Agent_Play("Decline");

                                var L_MigDialWhatToDoNext10_Text = "If this is not correct, click No.";
                                Agent_Speak(L_MigDialWhatToDoNext10_Text);

                        }

                        else if (g.document.all("radioTouchToneNo").checked) {

                                Agent_Play("Explain");

                                var L_MigDialWhatToDoNext11_Text = "Your phone settings are currently set to indicate that you do not have touch tone service.";
                                Agent_Speak(L_MigDialWhatToDoNext11_Text);

                                Agent_Play("Explain");

                                var L_MigDialWhatToDoNext12_Text = "If this is not correct, click Yes.";
                                Agent_Speak(L_MigDialWhatToDoNext12_Text);

                        }

                        Agent_Play("Blink");

                        break;

                // if the focus on the radio buttons or elsewhere

                default:

                        // check to see if region/area code controls are visible

                        if (g.document.all("drdyref_ctrl1").style.visibility != "hidden") {

                                // They are visible
                                // so check to see if the area code has a value

                                if (g.document.all("edtAreaCode").value == "") {

                                        // area code is empty
                                        // so tell user to fill it

                                        Agent_GestureAtElement(g.document.all("edtAreaCode"),"Left");

                                        var L_MigDialWhatToDoNext13_Text = "Click this text box and type your area code.";
                                        Agent_Speak(L_MigDialWhatToDoNext13_Text);

                                        Agent_Play("Blink");

                                        break;
                                }

                                else {

                                Agent_Play("Explain");

                                var L_MigDialWhatToDoNext14_Text = "If you are satisfied with the settings for your options on this screen,";
                                Agent_Speak(L_MigDialWhatToDoNext14_Text);

                                Agent_Play("RestPose");

                                var L_MigDialWhatToDoNext15_Text = "And you are ready to have Windows dial the number,";
                                Agent_Speak(L_MigDialWhatToDoNext15_Text);

                                }

                        }

                        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

                        var L_MigDialWhatToDoNext16_Text = "Click the Next button to begin dialing.";
                        Agent_Speak(L_MigDialWhatToDoNext16_Text);

                        break;

        }

}

function Agent_MigDialCommand_AboutThisStep() {

        Agent_Play("Explain");

        var L_MigDialAboutThisStep1_Text = "At this point, Windows needs to make a phone call.";
        Agent_Speak(L_MigDialAboutThisStep1_Text);

        Agent_Play("Pleased");

        var L_MigDialAboutThisStep2_Text = "This will enable you to use your existing Internet account on this computer.";
        Agent_Speak(L_MigDialAboutThisStep2_Text);

        var RegionOptions = g.document.all("selCountry");
        var PulseToneOption = g.document.all("PulseToneDialing");

        if (g.document.all("drdyref_ctrl1").style.visibility != "hidden") {

                Agent_MoveToElement(RegionOptions,"Left");

                Agent_Play("Explain");

                var L_MigDialAboutThisStep3_Text = "Options on this page determine how the call will be made.";
                Agent_Speak(L_MigDialAboutThisStep3_Text);

                Agent_GestureAtElement(RegionOptions,"Left");

                var L_MigDialAboutThisStep4_Text = "Your country or region must be set here,";
                Agent_Speak(L_MigDialAboutThisStep4_Text);

                Agent_GestureAtElement(g.document.all("edtAreaCode"),"Left");

                var L_MigDialAboutThisStep5_Text = "And your area code must be entered here.";
                Agent_Speak(L_MigDialAboutThisStep5_Text);

        }

        // Check to see if the touch tone option is visible

        if (PulseToneOption.style.visibility !="hidden") {

                Agent_GestureAtElement(PulseToneOption, "Left");

                var L_MigDialAboutThisStep6_Text = "Your setting here indicates whether you have touch tone service.";
                Agent_Speak(L_MigDialAboutThisStep6_Text);

        }
        Agent_Play("Explain");

        var L_MigDialAboutThisStep7_Text = "When you are ready to proceed,";
        Agent_Speak(L_MigDialAboutThisStep7_Text);

        Agent_Play("Pleased");

        var L_MigDialAboutThisStep8_Text = "Just click the Next button.";
        Agent_Speak(L_MigDialAboutThisStep8_Text);

        Agent_Play("Blink");

}

function Agent_MigDialCommand_HowToMoveOn() {

                if (g.document.all("drdyref_ctrl1").style.visibility != "hidden") {

                var AreaCodeOption = g.document.all("edtAreaCode");

                Agent_GestureAtElement(g.document.all("selCountry"),"Left");

                var L_MigDialHowToMoveOn1_Text = "If you have selected your country or region setting,";
                Agent_Speak(L_MigDialHowToMoveOn1_Text);


                Agent_GestureAtElement(AreaCodeOption,"Left");

                var L_MigDialHowToMoveOn2_Text = "And entered your area code here,";
                Agent_Speak(L_MigDialHowToMoveOn2_Text);

        }

        if (g.document.all("PulseToneDialing").style.visibility != "hidden") {

                Agent_GestureAtElement(g.document.all("PulseToneDialing"), "Left");

                var L_MigDialHowToMoveOn3_Text = "Check to make sure your touch tone service setting is correct.";
                Agent_Speak(L_MigDialHowToMoveOn3_Text);

        }

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_MigDialHowToMoveOn4_Text = "You can begin dialing by clicking the Next button.";
        Agent_Speak(L_MigDialHowToMoveOn4_Text);

        Agent_Play("Think");

        var L_MigDialHowToMoveOn5_Text = "Or, if you want to skip this dialing step,";
        Agent_Speak(L_MigDialHowToMoveOn5_Text);

        Agent_Play("RestPose");

        var L_MigDialHowToMoveOn6_Text = "Just click the Skip button.";
        Agent_Speak(L_MigDialHowToMoveOn6_Text);

        Agent_Play("Blink");

}


function Agent_OnMigDialGotFocus(elem) {

        Agent_StopAll();

        if (elem.id == "radioTouchToneYes" || elem.id == "radioTouchToneNo") {

                var dir = "Right";

                Agent_MoveToElement(g.document.all("Tapi_TOUCHTONE_NO"), dir, 0);

                Agent_StartLookingAtElement(g.document.all("Tapi_TOUCHTONE_NO"), "Look" + dir);

        }

        else {
                var dir = "Left";

                Agent_MoveToElement(elem, dir, 0);

                Agent_StartLookingAtElement(elem, "Look" + dir);
        }

}

function Agent_OnMigDialKeyDown(elem, keyCode) {

	switch (elem.id) {
		case "selCountry":
		case "edtAreaCode":
		case "PulseToneDialing":
		case "Tapi_TOUCHTONE_NO":

			// Is it the Tab (or Shift-Tab) key?

			if (keyCode == 9) {

                // We don't want to start looking in this case
                // because we'll wind up looking at the wrong
                // thing. We will get a GotFocus event as a result
                // of the tab key which will move us along.

                return;
			}

			if (!Agent_IsLooking()) {

                Agent_StopAll();

                Agent_MoveToElement(elem, "Left", 0);
                Agent_StartLookingAtElement(elem, "LookLeft");
			}
			
			else {

                // We're already looking at it, just keep at it

                Agent_KeepLooking();
			}
			
			break;
			
		default:
			return;
			
	}
}

function Agent_OnMigDialElementClick(elem) {

        var dir = "Left";

        Agent_MoveToElement(elem, dir, 0);

        Agent_StartLookingAtElement(elem, "Look" + dir);

}

// --------------------- MigList Page (miglist.htm) Scripts ------------------------//

function Agent_MigListAddCommands() {

	var L_MigListAddCommands1_Text = "Tell me what to do &next";
	var L_MigListAddCommands2_Text = "Tell me about this &screen";
	var L_MigListAddCommands3_Text = "Tell me how to &move to the next screen";
	
	g_AgentCharacter.Commands.Add("Agent_MigListCommand_WhatToDoNext", L_MigListAddCommands1_Text);	
	g_AgentCharacter.Commands.Add("Agent_MigListCommand_AboutThisStep", L_MigListAddCommands2_Text);
	g_AgentCharacter.Commands.Add("Agent_MigListCommand_HowToMoveOn", L_MigListAddCommands3_Text);

	Agent_AddAssistantanceCommand();

}

function Agent_MigListIntro() {

}
	
function Agent_MigListCommand_WhatToDoNext() {

	// check to see if the list is hidden
	
	if (g.document.all("MigListTxt").style.display != "none") {

		Agent_GestureAtElement(g.document.all("selISPDropList"),"Left");
			
		var L_MigListWhatToDoNext1_Text = "Select your Internet Service Provider by clicking its entry in this list.";
		Agent_Speak(L_MigListWhatToDoNext1_Text);
				
		Agent_Play("Think");
			
		var L_MigListWhatToDoNext2_Text = "If you don't see your service provider listed,";
		Agent_Speak(L_MigListWhatToDoNext2_Text);
				
		Agent_Play("Explain");

		var L_MigListWhatToDoNext3_Text = "Click the entry in the list that indicates that your service provider is not in the list.";
		Agent_Speak(L_MigListWhatToDoNext3_Text);
				
		Agent_Play("Blink");
	}
	
	else {
	
		// The list is hidden
	
		Agent_Play("Decline");
		
		var L_MigListWhatToDoNext4_Text = "Windows does not offer account restoration for your Internet service provider."; 
		Agent_Speak(L_MigListWhatToDoNext4_Text);
		
		Agent_Play("Suggest");
		
		var L_MigListWhatToDoNext5_Text = "After completing this process, you will need to contact your Internet Service Provider for assistance in re-establishing your Internet account on this computer.";
		Agent_Speak(L_MigListWhatToDoNext5_Text);
		
		Agent_Play("Blink");
			
	}	
							
}

function Agent_MigListCommand_AboutThisStep() {

	// check to see if the list is hidden
	
	if (g.document.all("MigListTxt").style.display != "none") {
		
		// It's not hidden so it must be visible
			
		Agent_Play("Explain");

		var L_MigListAboutThisStep1_Text = "On this screen you specify the Internet Service Provider you want to use.";
		Agent_Speak(L_MigListAboutThisStep1_Text);
	
		Agent_Play("Pleased");
	
		var L_MigListAboutThisStep2_Text = "This will enable you to use your existing Internet account on this computer.";
		Agent_Speak(L_MigListAboutThisStep2_Text);

		Agent_Play("Blink");
	
	}
	
	else {
		
		// the list IS hidden
		
		Agent_Play("Decline");
		
		var L_MigListAboutThisStep3_Text = "I'm sorry. Windows cannot retrieve your account settings for your Internet service provider."; 
		Agent_Speak(L_MigListAboutThisStep3_Text);
		
		Agent_Play("Suggest");
		
		var L_MigListAboutThisStep4_Text = "After completing this process, you will need to contact your Internet Service Provider for assistance in re-establishing your Internet account on this computer.";
		Agent_Speak(L_MigListAboutThisStep4_Text);
		
		Agent_Play("Blink");
	
	}
}

function Agent_MigListCommand_HowToMoveOn() {

	if (g.document.all("MigListTxt").style.display != "none") {
	
		// The list is not hidden
		
		Agent_GestureAtElement(g.document.all("selISPDropList"),"Left");
	
		var L_MigListHowToMoveOn1_Text = "Once you have selected your Internet Service Provider from this list,";
		Agent_Speak(L_MigListHowToMoveOn1_Text);		
			
		Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

		var L_MigListHowToMoveOn2_Text = "Click the Next button to continue.";
		Agent_Speak(L_MigListHowToMoveOn2_Text);		
			
		Agent_Play("Blink");
	}
	
	else {
	
		// The list is hidden

		Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

		var L_MigListHowToMoveOn3_Text = "Click the Next button to continue.";
		Agent_Speak(L_MigListHowToMoveOn3_Text);		
			
		Agent_Play("Blink");
	}
	
}


function Agent_OnMigListGotFocus(elem) {

	Agent_StopAll();
	
	if (elem.id == "selISPDropList") {
		
		var dir = "Right";
		
		Agent_MoveToElement(g.document.all("selISPDropList"), dir, 0);
		
		Agent_StartLookingAtElement(g.document.all("selISPDropList"), "Look" + dir);
		
	}
				
}

function Agent_OnMigListKeyDown(elem, keyCode) {

	switch (elem.id) {
	
		case "selISPDropList":

		// Is it the Tab (or Shift-Tab) key?
	
		if (keyCode == 9) {
	
			// We don't want to start looking in this case
			// because we'll wind up looking at the wrong 
			// thing. We will get a GotFocus event as a result
			// of the tab key which will move us along.
		
			return;
		}

		if (!Agent_IsLooking()) {
	
			Agent_StopAll();
				
			Agent_MoveToElement(elem, "Left", 0);
			Agent_StartLookingAtElement(elem, "LookLeft");
		}
	
		else {
	
			// We're already looking at it, just keep at it
		
			Agent_KeepLooking();
		}
		
		break;
		
	default:
		return;
		
	}

}

function Agent_OnMigListElementClick(elem) {

	var dir = "Right";
	
	Agent_MoveToElement(elem, dir, 0);
		
	Agent_StartLookingAtElement(elem, "Look" + dir);
	
}

// --------------------- MigPage Page (MigPage.htm) Scripts ------------------------//

function Agent_MigPageAddCommands() {

	var L_MigPageAddCommands1_Text = "Tell me what to do &next";
	var L_MigPageAddCommands2_Text = "Tell me about this &screen";
	var L_MigPageAddCommands3_Text = "Tell me how to &move to the next screen";
	
	g_AgentCharacter.Commands.Add("Agent_MigPageCommand_WhatToDoNext", L_MigPageAddCommands1_Text);	
	g_AgentCharacter.Commands.Add("Agent_MigPageCommand_AboutThisStep", L_MigPageAddCommands2_Text);
	g_AgentCharacter.Commands.Add("Agent_MigPageCommand_HowToMoveOn", L_MigPageAddCommands3_Text);

	Agent_AddAssistantanceCommand();

}

function Agent_MigPageIntro() {

}
	
function Agent_MigPageCommand_WhatToDoNext() {
		
	var L_MigPageWhatToDoNext1_Text = "When you are done with this page.";
	Agent_Speak(L_MigPageWhatToDoNext1_Text);
	
	Agent_GestureAtElement(g.btnNext, "TopCenterWidth");
			
	var L_MigPageWhatToDoNext2_Text = "Click the Next button.";
	Agent_Speak(L_MigPageWhatToDoNext2_Text);
				
	Agent_Play("Blink");
			
}

function Agent_MigPageCommand_AboutThisStep() {

	Agent_Play("Explain");

	var L_MigPageAboutThisStep1_Text = "On this screen, we will try to enable your Internet account with your existing service provider.";
	Agent_Speak(L_MigPageAboutThisStep1_Text);
	
	Agent_Play("Pleased");
	
	var L_MigPageAboutThisStep2_Text = "Just follow the instructions on this screen provided by your Internet service provider.";
	Agent_Speak(L_MigPageAboutThisStep2_Text);

	Agent_Play("Blink");
	
}

function Agent_MigPageCommand_HowToMoveOn() {

	Agent_Play("Explain");
	
	var L_MigPageHowToMoveOn1_Text = "When you have completed this screen,";
	Agent_Speak(L_MigPageHowToMoveOn1_Text);		
			
	Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

	var L_MigPageHowToMoveOn2_Text = "Click the Next button to continue.";
	Agent_Speak(L_MigPageHowToMoveOn2_Text);		
			
	Agent_Play("Blink");
	
}

// --------------------- ISPDial Page (drdyisp.htm) Scripts ------------------------//

function Agent_ISPDialAddCommands() {

        var L_ISPDialAddCommands1_Text = "Tell me what to do &next";
        var L_ISPDialAddCommands2_Text = "Tell me about this &screen";
        var L_ISPDialAddCommands3_Text = "Tell me how to &move to the next screen";

        g_AgentCharacter.Commands.Add("Agent_ISPDialCommand_WhatToDoNext", L_ISPDialAddCommands1_Text);
        g_AgentCharacter.Commands.Add("Agent_ISPDialCommand_AboutThisStep", L_ISPDialAddCommands2_Text);
        g_AgentCharacter.Commands.Add("Agent_ISPDialCommand_HowToMoveOn", L_ISPDialAddCommands3_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_ISPDialIntro() {

}

function Agent_ISPDialCommand_WhatToDoNext() {

        switch (g_strAgentLastFocusID) {

                case "selCountry":

                        var elem = g.document.all(g_strAgentLastFocusID);

                        Agent_GestureAtElement(elem,"Left");

                        var L_ISPDialWhatToDoNext1_Text = "Select the country or region where you are now, from this list.";
                        Agent_Speak(L_ISPDialWhatToDoNext1_Text);

                        Agent_Play("Blink");

                        var L_ISPDialWhatToDoNext2_Text = "To view the list,";
                        Agent_Speak(L_ISPDialWhatToDoNext2_Text);

                        Agent_GestureAtElement(elem,"Right");

                        var L_ISPDialWhatToDoNext3_Text = "Click the down arrow,";
                        Agent_Speak(L_ISPDialWhatToDoNext3_Text);

                        Agent_Play("RestPose");

                        var L_ISPDialWhatToDoNext4_Text = "Or, press the Alt + Down Arrow keys.";
                        Agent_Speak(L_ISPDialWhatToDoNext4_Text);

                        Agent_Play("Explain");

                        var L_ISPDialWhatToDoNext5_Text = "Then click your selection in the list.";
                        Agent_Speak(L_ISPDialWhatToDoNext5_Text);

                        Agent_Play("Blink");

                        break;

                case "edtAreaCode":

                        // Check to see if area code has a value

                        if (g.document.all(g_strAgentLastFocusID).value == "") {

                                // It doesn't have a value
                                // so point at it and tell the user to enter a value

                                Agent_GestureAtElement(g.document.all(g_strAgentLastFocusID),"Left");

                                var L_ISPDialWhatToDoNext6_Text = "Type in your area code here.";
                                Agent_Speak(L_ISPDialWhatToDoNext6_Text);

                                Agent_Play("Blink");

                        }

                        // Area code has a value

                        else {

                                //Check to see if the touch tone option is visible

                                if (g.document.all("PulseToneDialing").style.visibility != "hidden") {

                                        // Touch tone option is visible
                                        // so tell user to check that option

                                        Agent_GestureAtElement(g.document.all("PulseToneDialing"), "Left");

                                        var L_ISPDialWhatToDoNext7_Text = "Check your touch tone service option.";
                                        Agent_Speak(L_ISPDialWhatToDoNext7_Text);

                                }

                                // Touch tone dialing option is not visible
                                // and area code has a value

                                else {

                                        // Tell the user the click the Next button

                                        Agent_Play("Think");

                                        var L_ISPDialWhatToDoNext8_Text = "Click the Next button to begin dialing.";
                                        Agent_Speak(L_ISPDialWhatToDoNext8_Text);

                                        Agent_Play("Blink");

                                }

                        }

                        break;

                case "radioTouchToneYes":
                case "radioTouchToneNo":

                        if (g.document.all("radioTouchToneYes").checked) {

                                Agent_Play("Explain");

                                var L_ISPDialWhatToDoNext9_Text = "Your phone settings are currently set to indicate that you have touch tone service.";
                                Agent_Speak(L_ISPDialWhatToDoNext9_Text);

                                Agent_Play("Decline");

                                var L_ISPDialWhatToDoNext10_Text = "If this is not correct, click No.";
                                Agent_Speak(L_ISPDialWhatToDoNext10_Text);

                        }

                        else if (g.document.all("radioTouchToneNo").checked) {

                                Agent_Play("Explain");

                                var L_ISPDialWhatToDoNext11_Text = "Your phone settings are currently set to indicate that you do not have touch tone service.";
                                Agent_Speak(L_ISPDialWhatToDoNext11_Text);

                                Agent_Play("Explain");

                                var L_ISPDialWhatToDoNext12_Text = "If this is not correct, click Yes.";
                                Agent_Speak(L_ISPDialWhatToDoNext12_Text);

                        }

                        Agent_Play("Blink");

                        break;

                // if the focus on the radio buttons or elsewhere

                default:

                        // check to see if region/area code controls are visible

                        if (g.document.all("DialRdy_ctrl1").style.visibility != "hidden") {

                                // They are visible
                                // so check to see if the area code has a value

                                if (g.document.all("edtAreaCode").value == "") {

                                        // area code is empty
                                        // so tell user to fill it

                                        Agent_GestureAtElement(g.document.all("edtAreaCode"),"Left");

                                        var L_ISPDialWhatToDoNext13_Text = "Click this text box and type your area code.";
                                        Agent_Speak(L_ISPDialWhatToDoNext13_Text);

                                        Agent_Play("Blink");

                                        break;
                                }

                                else {

                                Agent_Play("Explain");

                                var L_ISPDialWhatToDoNext14_Text = "If you are satisfied with the settings for your options on this screen,";
                                Agent_Speak(L_ISPDialWhatToDoNext14_Text);

                                Agent_Play("RestPose");

                                var L_ISPDialWhatToDoNext15_Text = "And you are ready to have Windows dial the number,";
                                Agent_Speak(L_ISPDialWhatToDoNext15_Text);

                                }

                        }

                        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

                        var L_ISPDialWhatToDoNext16_Text = "Click the Next button to begin dialing.";
                        Agent_Speak(L_ISPDialWhatToDoNext16_Text);

                        break;

        }


}

function Agent_ISPDialCommand_AboutThisStep() {

        Agent_Play("Explain");

        var L_ISPDialAboutThisStep1_Text = "At this point, Windows needs to make a phone call.";
        Agent_Speak(L_ISPDialAboutThisStep1_Text);

        Agent_Play("Pleased");

        var L_ISPDialAboutThisStep2_Text = "This is to sign you up for your new Internet account.";
        Agent_Speak(L_ISPDialAboutThisStep2_Text);


        var RegionOptions = g.document.all("selCountry");
        var PulseToneOption = g.document.all("PulseToneDialing");

        if (g.document.all("DialRdy_ctrl1").style.visibility != "hidden") {

                Agent_MoveToElement(RegionOptions,"Left");

                Agent_Play("Explain");

                var L_ISPDialAboutThisStep3_Text = "Options on this page determine how the call will be made.";
                Agent_Speak(L_ISPDialAboutThisStep3_Text);

                Agent_GestureAtElement(RegionOptions,"Left");

                var L_ISPDialAboutThisStep4_Text = "Your country or region must be set here,";
                Agent_Speak(L_ISPDialAboutThisStep4_Text);

                Agent_GestureAtElement(g.document.all("edtAreaCode"),"Left");

                var L_ISPDialAboutThisStep5_Text = "And your area code must be entered here.";
                Agent_Speak(L_ISPDialAboutThisStep5_Text);

        }

        // Check to see if the touch tone option is visible

        if (PulseToneOption.style.visibility !="hidden") {

                Agent_GestureAtElement(PulseToneOption, "Left");

                var L_ISPDialAboutThisStep6_Text = "Your setting here indicates whether you have touch tone service.";
                Agent_Speak(L_ISPDialAboutThisStep6_Text);

        }
        Agent_Play("Explain");

        var L_ISPDialAboutThisStep7_Text = "When you are ready to proceed,";
        Agent_Speak(L_ISPDialAboutThisStep7_Text);

        Agent_Play("Pleased");

        var L_ISPDialAboutThisStep8_Text = "Just click the Next button.";
        Agent_Speak(L_ISPDialAboutThisStep8_Text);

        Agent_Play("Blink");

}

function Agent_ISPDialCommand_HowToMoveOn() {

        if (g.document.all("DialRdy_ctrl1").style.visibility != "hidden") {

                var AreaCodeOption = g.document.all("edtAreaCode");

                Agent_GestureAtElement(g.document.all("selCountry"),"Left");

                var L_ISPDialHowToMoveOn1_Text = "If you have selected your country or region setting,";
                Agent_Speak(L_ISPDialHowToMoveOn1_Text);


                Agent_GestureAtElement(AreaCodeOption,"Left");

                var L_ISPDialHowToMoveOn2_Text = "And entered your area code here,";
                Agent_Speak(L_ISPDialHowToMoveOn2_Text);

        }

        if (g.document.all("PulseToneDialing").style.visibility != "hidden") {

                Agent_GestureAtElement(g.document.all("PulseToneDialing"), "Left");

                var L_ISPDialHowToMoveOn3_Text = "Check to make sure your touch tone service setting is correct.";
                Agent_Speak(L_ISPDialHowToMoveOn3_Text);

        }

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_ISPDialHowToMoveOn4_Text = "You can begin dialing by clicking the Next button.";
        Agent_Speak(L_ISPDialHowToMoveOn4_Text);

        Agent_Play("Think");

        var L_ISPDialHowToMoveOn5_Text = "Or, if you want to skip this dialing step,";
        Agent_Speak(L_ISPDialHowToMoveOn5_Text);

        Agent_Play("RestPose");

        var L_ISPDialHowToMoveOn6_Text = "Just click the Skip button.";
        Agent_Speak(L_ISPDialHowToMoveOn6_Text);

        Agent_Play("Blink");

}

function Agent_OnISPDialGotFocus(elem) {

        Agent_StopAll();

        if (elem.id == "radioTouchToneYes" || elem.id == "radioTouchToneNo") {

                var dir = "Right";

                Agent_MoveToElement(g.document.all("Tapi_TOUCHTONE_NO"), dir, 0);

                Agent_StartLookingAtElement(g.document.all("Tapi_TOUCHTONE_NO"), "Look" + dir);

        }

        else {
                var dir = "Left";

                Agent_MoveToElement(elem, dir, 0);

                Agent_StartLookingAtElement(elem, "Look" + dir);
        }

}

function Agent_OnISPDialKeyDown(elem, keyCode) {

	switch (elem.id) {
		case "selCountry":
		case "edtAreaCode":
		case "PulseToneDialing":
		case "Tapi_TOUCHTONE_NO":

	        // Is it the Tab (or Shift-Tab) key?

		    if (keyCode == 9) {

                // We don't want to start looking in this case
                // because we'll wind up looking at the wrong
                // thing. We will get a GotFocus event as a result
                // of the tab key which will move us along.

                return;
			}

			if (!Agent_IsLooking()) {

                Agent_StopAll();

                Agent_MoveToElement(elem, "Left", 0);
                Agent_StartLookingAtElement(elem, "LookLeft");
			}
        
			else {

                // We're already looking at it, just keep at it

                Agent_KeepLooking();
			}
			
			break;
			
		default:
			return;
	}
	
}

function Agent_OnISPDialElementClick(elem) {

        var dir = "Left";

        Agent_MoveToElement(elem, dir, 0);

        Agent_StartLookingAtElement(elem, "Look" + dir);

}

// ------------- DialTone Page (dialtone.htm) Scripts -----------------//

function Agent_DialToneAddCommands() {

        var L_DialToneAddCommands1_Text = "Tell me what to do &next";
        var L_DialToneAddCommands2_Text = "Tell me what to &do if I need to move my computer";
        var L_DialToneAddCommands3_Text = "Tell me about this &screen";
        var L_DialToneAddCommands4_Text = "Tell me how to &move to the next screen";

        g_AgentCharacter.Commands.Add("Agent_DialToneCommand_WhatToDoNext", L_DialToneAddCommands1_Text);
        g_AgentCharacter.Commands.Add("Agent_DialToneCommand_HowToMoveComputer", L_DialToneAddCommands2_Text);
        g_AgentCharacter.Commands.Add("Agent_DialToneCommand_AboutThisScreen", L_DialToneAddCommands3_Text);
        g_AgentCharacter.Commands.Add("Agent_DialToneCommand_HowToMoveOn", L_DialToneAddCommands4_Text);

        Agent_AddAssistantanceCommand();
}

function Agent_DialToneIntro() {
}

function Agent_DialToneCommand_AboutThisScreen() {

        Agent_Play("StartListening");

        var L_DialToneIntro1_Text = "Windows could not detect a dial tone.";
        Agent_Speak(L_DialToneIntro1_Text);

        Agent_MoveToElement(g.document.all("imgDialTone"),"Left");

        Agent_Play("Confused");

        var L_DialToneIntro2_Text = "There could be several reasons for this.";
        Agent_Speak(L_DialToneIntro2_Text);

        Agent_Play("Read");

        var L_DialToneIntro3_Text = "First, check to make sure that the phone cable for your computer is correctly connected.";
        Agent_Speak(L_DialToneIntro3_Text);

        Agent_Play("ReadContinued");

        var L_DialToneIntro4_Text = "Second, make sure that no one is trying to use your phone line right now.";
        Agent_Speak(L_DialToneIntro4_Text);


        Agent_Play("ReadReturn");


        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_DialToneIntro7_Text = "Then click the Redial button to try dialing again.";
        Agent_Speak(L_DialToneIntro7_Text);

        Agent_Play("Blink");

}

function Agent_DialToneCommand_WhatToDoNext() {

        Agent_GestureAtElement(g.document.all("imgDialTone"),"Left");

        var L_DialToneWhatToDoNext1_Text = "Check your computer's connection to your phone line,";
        Agent_Speak(L_DialToneWhatToDoNext1_Text);

        Agent_Play("Think");

        var L_DialToneWhatToDoNext2_Text = "Then check to make sure that your phone line is not already in use,";
        Agent_Speak(L_DialToneWhatToDoNext2_Text);

        Agent_Play("Explain");

        var L_DialToneWhatToDoNext3_Text = "Then click the Redial button to try dialing again.";
        Agent_Speak(L_DialToneWhatToDoNext3_Text);

        Agent_Play("Blink");

}

function Agent_DialToneCommand_HowToMoveComputer() {

        Agent_Play("Suggest");

        var L_DialToneHowToMoveComputer1_Text = "If you need to move your computer to connect it to your phone line,";
        Agent_Speak(L_DialToneHowToMoveComputer1_Text);

        Agent_Play("Alert");

        var L_DialToneHowToMoveComputer2_Text = "Make sure the power is off!";
        Agent_Speak(L_DialToneHowToMoveComputer2_Text);

        Agent_Play("Pleased");

        var L_DialToneHowToMoveComputer3_Text = "When you restart your computer, Windows will resume this process where you left off.";
        Agent_Speak(L_DialToneHowToMoveComputer3_Text);

        Agent_Play("Blink");

}

function Agent_DialToneCommand_HowToMoveOn() {

        Agent_GestureAtElement(g.document.all("imgDialTone"),"Left");

        var L_DialToneHowToMoveOn1_Text = "If you have already checked your computer and phone connection,";
        Agent_Speak(L_DialToneHowToMoveOn1_Text);

        Agent_Play("Think");

        var L_DialToneHowToMoveOn2_Text = "And you have confirmed that your phone line is not in use,";
        Agent_Speak(L_DialToneHowToMoveOn2_Text);


        Agent_Play("Explain");

        var L_DialToneHowToMoveOn4_Text = "Then click the Redial button to try dialing again.";
        Agent_Speak(L_DialToneHowToMoveOn4_Text);

        Agent_Play("Blink");
        Agent_Play("Think");

        var L_DialToneHowToMoveOn5_Text = "Or, if you want to continue without redialing,";
        Agent_Speak(L_DialToneHowToMoveOn5_Text);

        Agent_Play("RestPose");

        var L_DialToneHowToMoveOn6_Text = "Click the Skip button.";
        Agent_Speak(L_DialToneHowToMoveOn6_Text);

        Agent_Play("Blink");

}

// ------------- CnnctErr Page (cnncterr.htm) Scripts -----------------//

function Agent_CnnctErrAddCommands() {

        var L_CnnctErrAddCommands1_Text = "Tell me what to do &next";
        var L_CnnctErrAddCommands2_Text = "Tell me how to &turn off call waiting";
        var L_CnnctErrAddCommands3_Text = "Tell me about this &screen";
        var L_CnnctErrAddCommands4_Text = "Tell me how to &move to the next screen";

        g_AgentCharacter.Commands.Add("Agent_CnnctErrCommand_WhatToDoNext", L_CnnctErrAddCommands1_Text);
        g_AgentCharacter.Commands.Add("Agent_CnnctErrCommand_HowToTurnOffCallWaiting", L_CnnctErrAddCommands2_Text);
        g_AgentCharacter.Commands.Add("Agent_CnnctErrCommand_AboutThisScreen", L_CnnctErrAddCommands3_Text);
        g_AgentCharacter.Commands.Add("Agent_CnnctErrCommand_HowToMoveOn", L_CnnctErrAddCommands4_Text);

        Agent_AddAssistantanceCommand();
}

function Agent_CnnctErrIntro() {

}

function Agent_CnnctErrCommand_AboutThisScreen() {

        Agent_Play("Surprised");

        var L_CnnctErrIntro1_Text = "Your phone connection to register was interrupted.";
        Agent_Speak(L_CnnctErrIntro1_Text);

        Agent_MoveToElement(g.document.all("txtBullet1"),"Left");

        Agent_Play("Confused");

        var L_CnnctErrIntro2_Text = "There could be several reasons for this.";
        Agent_Speak(L_CnnctErrIntro2_Text);

        Agent_Play("Read");

        var L_CnnctErrIntro3_Text = "First, you may not have been actively using your connection for an extended period of time and you were automatically disconnected.";
        Agent_Speak(L_CnnctErrIntro3_Text);

        Agent_Play("ReadContinued");

        var L_CnnctErrIntro4_Text = "Second, someone may have tried to use your phone line while you were connected.";
        Agent_Speak(L_CnnctErrIntro4_Text);

        Agent_Play("ReadContinued");

        var L_CnnctErrIntro5_Text = "Third, if you have call waiting, you may have been interrupted by an incoming call.";
        Agent_Speak(L_CnnctErrIntro5_Text);

        Agent_Play("ReadReturn");

        Agent_GestureAtElement(g.document.all("Callwait"),"Left");

        var L_CnnctErrIntro6_Text = "If your phone service includes call waiting, and you know the number to turn it off, enter it here.";
        Agent_Speak(L_CnnctErrIntro6_Text);

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_CnnctErrIntro7_Text = "Then click the Redial button to try to reconnect.";
        Agent_Speak(L_CnnctErrIntro7_Text);

        Agent_Play("Blink");

}

function Agent_CnnctErrCommand_WhatToDoNext() {

        Agent_GestureAtElement(g.document.all("txtBullet1"),"Left");

        var L_CnnctErrWhatToDoNext1_Text = "If you have resolved all these potential causes,";
        Agent_Speak(L_CnnctErrWhatToDoNext1_Text);

        Agent_Play("Think");

        var L_CnnctErrWhatToDoNext2_Text = "And you want to try reconnecting,";
        Agent_Speak(L_CnnctErrWhatToDoNext2_Text);

        Agent_Play("Explain");

        var L_CnnctErrWhatToDoNext3_Text = "Click the Redial button to try again.";
        Agent_Speak(L_CnnctErrWhatToDoNext3_Text);

        Agent_Play("Blink");

}

function Agent_CnnctErrCommand_HowToTurnOffCallWaiting() {

        Agent_Play("Explain");

        var L_CnnctErrHowToTurnOffCallWaiting1_Text = "If you want to turn off your phone's call waiting service, while you are making this connection,";
        Agent_Speak(L_CnnctErrHowToTurnOffCallWaiting1_Text);

        Agent_GestureAtElement(g.document.all("Callwait"),"Left");

        var L_CnnctErrHowToTurnOffCallWaiting2_Text = "Enter that number here.";
        Agent_Speak(L_CnnctErrHowToTurnOffCallWaiting2_Text);

        Agent_Play("Blink");

        Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

        var L_CnnctErrHowToTurnOffCallWaiting3_Text = "Then, click the Redial button.";
        Agent_Speak(L_CnnctErrHowToTurnOffCallWaiting3_Text);

        Agent_Play("Blink");

}

function Agent_CnnctErrCommand_HowToMoveOn() {

        Agent_Play("Explain");

        var L_CnnctErrHowToMoveOn1_Text = "In order to proceed, you need to choose to reconnect or skip this step.";
        Agent_Speak(L_CnnctErrHowToMoveOn1_Text);

        Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

        var L_CnnctErrHowToMoveOn2_Text = "Click the Redial button to try reconnecting,";
        Agent_Speak(L_CnnctErrHowToMoveOn2_Text);

        Agent_GestureAtElement(g.btnSkip,"TopCenterWidth");

        var L_CnnctErrHowToMoveOn3_Text = "Or, click the Skip button to continue without retrying.";
        Agent_Speak(L_CnnctErrHowToMoveOn3_Text);

        Agent_Play("Blink");

}

function Agent_OnCnnctErrGotFocus(elem) {

        Agent_StopAll();

        var dir = "Left";

        Agent_MoveToElement(elem, dir, 0);

        Agent_StartLookingAtElement(elem, "Look" + dir);

}

function Agent_OnCnnctErrKeyDown(elem, keyCode) {

	switch (elem.id) {
		case "Callwait":

	        // Is it the Tab (or Shift-Tab) key?

		    if (keyCode == 9) {

                // We don't want to start looking in this case
                // because we'll wind up looking at the wrong
                // thing. We will get a GotFocus event as a result
                // of the tab key which will move us along.

                return;
			}

			if (!Agent_IsLooking()) {

                Agent_StopAll();

                Agent_MoveToElement(elem, "Left", 0);
                Agent_StartLookingAtElement(elem, "LookLeft");
			}
        
			else {

                // We're already looking at it, just keep at it

                Agent_KeepLooking();
			}

			break;
			
		default:
			return;
	}
	
}

// ------------- HandShake Page (hndshake.htm) Scripts -----------------//

function Agent_HandShakeAddCommands() {

        var L_HandShakeAddCommands1_Text = "Tell me what to do &next";
        var L_HandShakeAddCommands2_Text = "Tell me about this &screen";
        var L_HandShakeAddCommands3_Text = "Tell me how to &move to the next screen";

        g_AgentCharacter.Commands.Add("Agent_HandShakeCommand_WhatToDoNext", L_HandShakeAddCommands1_Text);
        g_AgentCharacter.Commands.Add("Agent_HandShakeCommand_AboutThisScreen", L_HandShakeAddCommands2_Text);
        g_AgentCharacter.Commands.Add("Agent_HandShakeCommand_HowToMoveOn", L_HandShakeAddCommands3_Text);

        Agent_AddAssistantanceCommand();
}

function Agent_HandShakeIntro() {

}

function Agent_HandShakeCommand_AboutThisScreen() {

        Agent_Play("Decline");

        var L_HandShakeIntro1_Text = "Windows was unable to connect at this time.";
        Agent_Speak(L_HandShakeIntro1_Text);

        Agent_Play("Confused");

        var L_HandShakeIntro2_Text = "I am not sure why.";
        Agent_Speak(L_HandShakeIntro2_Text);

        Agent_Play("Explain");

        var L_HandShakeIntro3_Text = "Try waiting a few minutes,";
        Agent_Speak(L_HandShakeIntro3_Text);

        Agent_Play("RestPose");

        var L_HandShakeIntro4_Text = "Then click the Redial button to try again.";
        Agent_Speak(L_HandShakeIntro4_Text);

        Agent_Play("Blink");

}

function Agent_HandShakeCommand_WhatToDoNext() {

        Agent_Play("Explain");

        var L_HandShakeWhatToDoNext1_Text = "Wait a few minutes, then click the Redial button.";
        Agent_Speak(L_HandShakeWhatToDoNext1_Text);

        Agent_Play("Confused");

        var L_HandShakeWhatToDoNext2_Text = "If you have already tried this a couple times,";
        Agent_Speak(L_HandShakeWhatToDoNext2_Text);

        Agent_Play("Alert");

        var L_HandShakeWhatToDoNext3_Text = "Contact your computer manufacturer.";
        Agent_Speak(L_HandShakeWhatToDoNext3_Text);

        Agent_Play("Think");

        var L_HandShakeWhatToDoNext4_Text = "Or click the Skip button to continue without registering your computer.";
        Agent_Speak(L_HandShakeWhatToDoNext4_Text);

        Agent_Play("Blink");

}

function Agent_HandShakeCommand_HowToMoveOn() {

        Agent_Play("Explain");

        var L_HandShakeHowToMoveOn1_Text = "Wait a few minutes,";
        Agent_Speak(L_HandShakeHowToMoveOn1_Text);

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_HandShakeHowToMoveOn2_Text = "Then click the Redial button to try connecting again.";
        Agent_Speak(L_HandShakeHowToMoveOn2_Text);

        Agent_Play("Decline");

        var L_HandShakeHowToMoveOn3_Text = "Or if you have already tried this,";
        Agent_Speak(L_HandShakeHowToMoveOn3_Text);

        Agent_Play("RestPose")

        var L_HandShakeHowToMoveOn4_Text = "Contact your computer manufacturer.";
        Agent_Speak(L_HandShakeHowToMoveOn4_Text);

        Agent_Play("Think");

        var L_HandShakeHowToMoveOn5_Text = "Or if you want to Skip registering your computer at this time,";
        Agent_Speak(L_HandShakeHowToMoveOn5_Text);

        Agent_GestureAtElement(g.btnSkip, "TopCenterWidth");

        var L_HandShakeHowToMoveOn6_Text = "Click the Skip button.";
        Agent_Speak(L_HandShakeHowToMoveOn6_Text);

        Agent_Play("Blink");

}


// ------------- NoAnswer Page (noanswer.htm) Scripts -----------------//

function Agent_NoAnswerAddCommands() {

        var L_NoAnswerAddCommands1_Text = "Tell me what to do &next";
        var L_NoAnswerAddCommands2_Text = "Tell me what to do if the &phone number is incorrect";
        var L_NoAnswerAddCommands3_Text = "Tell me about this &screen";
        var L_NoAnswerAddCommands4_Text = "Tell me how to &move to the next screen";

        g_AgentCharacter.Commands.Add("Agent_NoAnswerCommand_WhatToDoNext", L_NoAnswerAddCommands1_Text);
        g_AgentCharacter.Commands.Add("Agent_NoAnswerCommand_WhatToDoPhoneNumberIncorrect", L_NoAnswerAddCommands2_Text);
        g_AgentCharacter.Commands.Add("Agent_NoAnswerCommand_AboutThisScreen", L_NoAnswerAddCommands3_Text);
        g_AgentCharacter.Commands.Add("Agent_NoAnswerCommand_HowToMoveOn", L_NoAnswerAddCommands4_Text);

        Agent_AddAssistantanceCommand();
}

function Agent_NoAnswerIntro() {

}

function Agent_NoAnswerCommand_AboutThisScreen() {

        Agent_Play("Confused");

        var L_NoAnswerIntro1_Text = "The phone number we tried to dial did not answer.";
        Agent_Speak(L_NoAnswerIntro1_Text);

        Agent_GestureAtElement(g.document.all("edtPhoneNumber"),"Left");

        var L_NoAnswerIntro2_Text = "Check to see if the number looks correct.";
        Agent_Speak(L_NoAnswerIntro2_Text);

        Agent_Play("Explain");

        var L_NoAnswerIntro3_Text = "If it looks OK, wait a few minutes,";
        Agent_Speak(L_NoAnswerIntro3_Text);

        Agent_Play("RestPose");

        var L_NoAnswerIntro4_Text = "Then click the Redial button to try again.";
        Agent_Speak(L_NoAnswerIntro4_Text);

        Agent_Play("Decline");

        var L_NoAnswerIntro5_Text = "However, if the number is incorrect,";
        Agent_Speak(L_NoAnswerIntro5_Text);

        Agent_GestureAtElement(g.document.all("edtPhoneNumber"),"Left");

        var L_NoAnswerIntro6_Text = "Click here and edit it.";
        Agent_Speak(L_NoAnswerIntro6_Text);

        Agent_Play("RestPose");

        var L_NoAnswerIntro7_Text = "And then click the Redial button.";
        Agent_Speak(L_NoAnswerIntro7_Text);

        Agent_Play("Think");

        var L_NoAnswerIntro8_Text ="You can always restore the original number that Windows tried to dial by clicking the Restore button.";
        Agent_Speak(L_NoAnswerIntro8_Text);

        Agent_Play("Blink");

}

function Agent_NoAnswerCommand_WhatToDoNext() {

        Agent_GestureAtElement(g.document.all("edtPhoneNumber"),"Left");

        var L_NoAnswerWhatToDoNext1_Text = "If you've checked the phone number here and it looks correct,";
        Agent_Speak(L_NoAnswerWhatToDoNext1_Text);

        Agent_Play("Think");

        var L_NoAnswerWhatToDoNext2_Text = "And you are ready to try reconnecting,";
        Agent_Speak(L_NoAnswerWhatToDoNext2_Text);

        Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

        var L_NoAnswerWhatToDoNext3_Text = "Click the Redial button.";
        Agent_Speak(L_NoAnswerWhatToDoNext3_Text);

        Agent_Play("Blink");

}

function Agent_NoAnswerCommand_WhatToDoPhoneNumberIncorrect() {

        Agent_GestureAtElement(g.document.all("edtPhoneNumber"),"Left");

        var L_NoAnswerPhoneNumberIncorrect1_Text = "If the phone number here is not correct,";
        Agent_Speak(L_NoAnswerPhoneNumberIncorrect1_Text);

        Agent_Play("Explain");

        var L_NoAnswerPhoneNumberIncorrect2_Text = "Click the text box.";
        Agent_Speak(L_NoAnswerPhoneNumberIncorrect2_Text);

        Agent_Play("Alert");

        var L_NoAnswerPhoneNumberIncorrect3_Text = "A blinking vertical line, known as the insertion point, should appear in the box.";
        Agent_Speak(L_NoAnswerPhoneNumberIncorrect3_Text);

        Agent_Play("RestPose");

        var L_NoAnswerPhoneNumberIncorrect4_Text = "Whatever you type will be entered at the insertion point.";
        Agent_Speak(L_NoAnswerPhoneNumberIncorrect4_Text);

        Agent_Play("Think");

        var L_NoAnswerPhoneNumberIncorrect5_Text = "You can move the insertion point in the text box by pressing the Left Arrow or Right Arrow keys on your keyboard.";
        Agent_Speak(L_NoAnswerPhoneNumberIncorrect5_Text);

        Agent_Play("Explain");

        var L_NoAnswerPhoneNumberIncorrect6_Text = "And you can use the Delete key to remove characters after the insertion point,";
        Agent_Speak(L_NoAnswerPhoneNumberIncorrect6_Text);

        Agent_Play("RestPose");

        var L_NoAnswerPhoneNumberIncorrect7_Text = "Or use the Backspace key to remove characters before the insertion point.";
        Agent_Speak(L_NoAnswerPhoneNumberIncorrect7_Text);

        Agent_Play("Blink");

}

function Agent_NoAnswerCommand_HowToMoveOn() {

        Agent_Play("Explain");

        var L_NoAnswerHowToMoveOn1_Text = "In order to proceed, you need to choose either to reconnect or to skip registering your computer at this time.";
        Agent_Speak(L_NoAnswerHowToMoveOn1_Text);

        Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

        var L_NoAnswerHowToMoveOn2_Text = "Click the Redial button to try reconnecting,";
        Agent_Speak(L_NoAnswerHowToMoveOn2_Text);

        Agent_GestureAtElement(g.btnSkip,"TopCenterWidth");

        var L_NoAnswerHowToMoveOn3_Text = "Or, click the Skip button to continue without registering.";
        Agent_Speak(L_NoAnswerHowToMoveOn3_Text);

        Agent_Play("Blink");

}

function Agent_OnNoAnswerGotFocus(elem) {

        Agent_StopAll();

        var dir = "Left";

        Agent_MoveToElement(elem, dir, 0);

        Agent_StartLookingAtElement(elem, "Look" + dir);

}

function Agent_OnNoAnswerKeyDown(elem, keyCode) {

	switch (elem.id) {
		case "edtPhoneNumber":

	        // Is it the Tab (or Shift-Tab) key?

		    if (keyCode == 9) {

                // We don't want to start looking in this case
                // because we'll wind up looking at the wrong
                // thing. We will get a GotFocus event as a result
                // of the tab key which will move us along.

                return;
			}

			if (!Agent_IsLooking()) {

                Agent_StopAll();

                Agent_MoveToElement(elem, "Left", 0);
                Agent_StartLookingAtElement(elem, "LookLeft");
			}
			
			else {

                // We're already looking at it, just keep at it

                Agent_KeepLooking();
			}
			
			break;
			
		default:
			return;
	
	}

}

// ------------- Pulse Page (pulse.htm) Scripts -----------------//

function Agent_PulseAddCommands() {

        var L_PulseAddCommands1_Text = "Tell me what to do &next";
        var L_PulseAddCommands2_Text = "Tell me about this &screen";
        var L_PulseAddCommands3_Text = "Tell me how to &move to the next screen";

        g_AgentCharacter.Commands.Add("Agent_PulseCommand_WhatToDoNext", L_PulseAddCommands1_Text);
        g_AgentCharacter.Commands.Add("Agent_PulseCommand_AboutThisScreen", L_PulseAddCommands2_Text);
        g_AgentCharacter.Commands.Add("Agent_PulseCommand_HowToMoveOn", L_PulseAddCommands3_Text);

        Agent_AddAssistantanceCommand();
}

function Agent_PulseIntro() {

}

function Agent_PulseCommand_AboutThisScreen() {

        Agent_Play("Uncertain");

        var L_PulseIntro1_Text = "Windows could not determine whether your phone uses tone or pulse dialing.";
        Agent_Speak(L_PulseIntro1_Text);

        Agent_Play("Explain");

        var L_PulseIntro2_Text = "On this screen, you specify your phone line's method of dialing.";
        Agent_Speak(L_PulseIntro2_Text);

        Agent_Play("RestPose");

        var L_PulseIntro3_Text = "Then click the Redial button to continue,";
        Agent_Speak(L_PulseIntro3_Text);

        Agent_Play("Think");

        var L_PulseIntro4_Text = "Or click the Skip button to continue without registering your computer.";
        Agent_Speak(L_PulseIntro4_Text);

        Agent_Play("Blink");

}

function Agent_PulseCommand_WhatToDoNext() {

        // Check to see if either radio button is checked

        if (!(g.document.all("tone").checked) && (!g.document.all("pulse").checked)) {

                // Nope, neither checked

                Agent_Play("RestPose");

                var L_PulseWhatToDoNext1_Text = "Please indicate the method of dialing your phone line uses.";
                Agent_Speak(L_PulseWhatToDoNext1_Text);

                Agent_GestureAtElement(g.document.all("tone"),"Left");

                var L_PulseWhatToDoNext2_Text = "Click here if your phone uses tone dialing.";
                Agent_Speak(L_PulseWhatToDoNext2_Text);

                Agent_GestureAtElement(g.document.all("pulse"),"Left");

                var L_PulseWhatToDoNext3_Text = "Or here for pulse dialing.";
                Agent_Speak(L_PulseWhatToDoNext3_Text);

                Agent_Play("Blink");

        }

        else {

                var L_PulseWhatToDoNext4_Text = "Click the Redial button to try dialing again.";
                Agent_Speak(L_PulseWhatToDoNext4_Text);

                Agent_Play("Blink");

        }

}

function Agent_PulseCommand_HowToMoveOn() {

        if ( !(g.document.all("tone").checked) && !(g.document.all("pulse").checked) ) {

                Agent_MoveToElement(g.document.all("tone"),"Left");

                var L_PulseHowToMoveOn1_Text = "You need to indicate the method of dialing your phone line uses.";
                Agent_Speak(L_PulseHowToMoveOn1_Text);

                Agent_Play("Explain");

                var L_PulseHowToMoveOn2_Text = "Then click the Redial button to continue.";
                Agent_Speak(L_PulseHowToMoveOn2_Text);

                Agent_Play("Think");

                var L_PulseHowToMoveOn3_Text = "Or if you would like to continue without registering your computer,";
                Agent_Speak(L_PulseHowToMoveOn3_Text);

                Agent_Play("RestPose");

                var L_PulseHowToMoveOn4_Text = "Click the Skip button.";
                Agent_Speak(L_PulseHowToMoveOn4_Text);

                Agent_Play("Blink");
        }

        else {

                var L_PulseHowToMoveOn5_Text = "Just click the Redial button to continue.";
                Agent_Speak(L_PulseHowToMoveOn5_Text);

                Agent_Play("Think");

                var L_PulseHowToMoveOn6_Text = "Or if you would like to continue without registering your computer,";
                Agent_Speak(L_PulseHowToMoveOn6_Text);

                Agent_Play("RestPose");

                var L_PulseHowToMoveOn7_Text = "Click the Skip button.";
                Agent_Speak(L_PulseHowToMoveOn7_Text);

                Agent_Play("Blink");

        }

}

function Agent_OnPulseElementClick(elem) {

        Agent_StopAll();

        Agent_MoveToElement(elem, "Left");

        switch (elem.id) {

                case "tone":

                        Agent_GestureAtElement(elem, "Left");

                        var L_PulseUserChoseYesOption1_Text = "You have indicated that you have tone dialing.";
                        Agent_Speak(L_PulseUserChoseYesOption1_Text);

                        break;

                case "pulse":

                        Agent_GestureAtElement(elem, "Left");

                        var L_PulseUserChoseNoOption1_Text = "You have indicated that you have pulse dialing.";
                        Agent_Speak(L_PulseUserChoseNoOption1_Text);

                        break;
        }

        Agent_Play("Pleased");

        var L_PulseTellUserHowToGoOn1_Text = "Now just click the Next button to proceed.";
        Agent_Speak(L_PulseTellUserHowToGoOn1_Text);

        Agent_Play("Blink");

}


// ------------- TooBusy Page (toobusy.htm) Scripts -----------------//

function Agent_TooBusyAddCommands() {

        var L_TooBusyAddCommands1_Text = "Tell me what to do &next";
        var L_TooBusyAddCommands2_Text = "Tell me what to do if the &phone number is incorrect";
        var L_TooBusyAddCommands3_Text = "Tell me about this &screen";
        var L_TooBusyAddCommands4_Text = "Tell me how to &move to the next screen";

        g_AgentCharacter.Commands.Add("Agent_TooBusyCommand_WhatToDoNext", L_TooBusyAddCommands1_Text);
        g_AgentCharacter.Commands.Add("Agent_TooBusyCommand_WhatToDoPhoneNumberIncorrect", L_TooBusyAddCommands2_Text);
        g_AgentCharacter.Commands.Add("Agent_TooBusyCommand_AboutThisScreen", L_TooBusyAddCommands3_Text);
        g_AgentCharacter.Commands.Add("Agent_TooBusyCommand_HowToMoveOn", L_TooBusyAddCommands4_Text);

        Agent_AddAssistantanceCommand();
}

function Agent_TooBusyIntro() {

}

function Agent_TooBusyCommand_AboutThisScreen() {

        Agent_Play("Decline");

        var L_TooBusyIntro1_Text = "The phone number you are trying to dial is busy.";
        Agent_Speak(L_TooBusyIntro1_Text);

        Agent_GestureAtElement(g.document.all("edtPhoneNumber"),"Left");

        var L_TooBusyIntro2_Text = "Check to see if the number looks correct.";
        Agent_Speak(L_TooBusyIntro2_Text);

        Agent_Play("Explain");

        var L_TooBusyIntro3_Text = "If it looks OK, wait a few minutes,";
        Agent_Speak(L_TooBusyIntro3_Text);

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_TooBusyIntro4_Text = "Then click the Redial button to try dialing again.";
        Agent_Speak(L_TooBusyIntro4_Text);

        Agent_Play("Decline");

        var L_TooBusyIntro5_Text = "However, if the number is incorrect,";
        Agent_Speak(L_TooBusyIntro5_Text);

        Agent_GestureAtElement(g.document.all("edtPhoneNumber"),"Left");

        var L_TooBusyIntro6_Text = "Click here and edit it.";
        Agent_Speak(L_TooBusyIntro6_Text);

        Agent_Play("RestPose");

        var L_TooBusyIntro7_Text = "And then click the Redial button.";
        Agent_Speak(L_TooBusyIntro7_Text);

        Agent_Play("Blink");

}

function Agent_TooBusyCommand_WhatToDoNext() {

        Agent_GestureAtElement(g.document.all("edtPhoneNumber"),"Left");

        var L_TooBusyWhatToDoNext1_Text = "If you've checked the phone number,";
        Agent_Speak(L_TooBusyWhatToDoNext1_Text);

        Agent_Play("Think");

        var L_TooBusyWhatToDoNext2_Text = "And you are ready to try reconnecting,";
        Agent_Speak(L_TooBusyWhatToDoNext2_Text);

        Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

        var L_TooBusyWhatToDoNext3_Text = "Click the Redial button.";
        Agent_Speak(L_TooBusyWhatToDoNext3_Text);

        Agent_Play("Blink");

}

function Agent_TooBusyCommand_WhatToDoPhoneNumberIncorrect() {

        Agent_GestureAtElement(g.document.all("edtPhoneNumber"),"Left");

        var L_TooBusyPhoneNumberIncorrect1_Text = "If the phone number here is not correct,";
        Agent_Speak(L_TooBusyPhoneNumberIncorrect1_Text);

        Agent_Play("Explain");

        var L_TooBusyPhoneNumberIncorrect2_Text = "Click the text box.";
        Agent_Speak(L_TooBusyPhoneNumberIncorrect2_Text);

        Agent_Play("Alert");

        var L_TooBusyPhoneNumberIncorrect3_Text = "A blinking vertical line, known as the insertion point, should appear in the box.";
        Agent_Speak(L_TooBusyPhoneNumberIncorrect3_Text);

        Agent_Play("RestPose");

        var L_TooBusyPhoneNumberIncorrect4_Text = "Whatever you type will be entered at the insertion point.";
        Agent_Speak(L_TooBusyPhoneNumberIncorrect4_Text);

        Agent_Play("Think");

        var L_TooBusyPhoneNumberIncorrect5_Text = "You can move the insertion point in the text box by pressing the Left Arrow or Right Arrow keys on your keyboard.";
        Agent_Speak(L_TooBusyPhoneNumberIncorrect5_Text);

        Agent_Play("Explain");

        var L_TooBusyPhoneNumberIncorrect6_Text = "And you can use the Delete key to remove characters after the insertion point,";
        Agent_Speak(L_TooBusyPhoneNumberIncorrect6_Text);

        Agent_Play("RestPose");

        var L_TooBusyPhoneNumberIncorrect7_Text = "Or use the Backspace key to remove characters before the insertion point.";
        Agent_Speak(L_TooBusyPhoneNumberIncorrect7_Text);

        Agent_Play("Blink");

}

function Agent_TooBusyCommand_HowToMoveOn() {

        Agent_Play("Explain");

        var L_TooBusyHowToMoveOn1_Text = "In order to proceed, you need to choose either reconnecting or skip registering your computer at this time.";
        Agent_Speak(L_TooBusyHowToMoveOn1_Text);

        Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

        var L_TooBusyHowToMoveOn2_Text = "Click the Redial button to try reconnecting,";
        Agent_Speak(L_TooBusyHowToMoveOn2_Text);

        Agent_GestureAtElement(g.btnSkip,"TopCenterWidth");

        var L_TooBusyHowToMoveOn3_Text = "Or, click the Skip button to continue without registering.";
        Agent_Speak(L_TooBusyHowToMoveOn3_Text);

        Agent_Play("Blink");

}

function Agent_OnTooBusyGotFocus(elem) {

        Agent_StopAll();

        var dir = "Left";

        Agent_MoveToElement(elem, dir, 0);

        Agent_StartLookingAtElement(elem, "Look" + dir);

}

function Agent_OnTooBusyKeyDown(elem, keyCode) {

	switch (elem.id) {
		case "edtPhoneNumber":

			// Is it the Tab (or Shift-Tab) key?

			if (keyCode == 9) {

                // We don't want to start looking in this case
                // because we'll wind up looking at the wrong
                // thing. We will get a GotFocus event as a result
                // of the tab key which will move us along.

                return;
			}

			if (!Agent_IsLooking()) {

                Agent_StopAll();

                Agent_MoveToElement(elem, "Left", 0);
                Agent_StartLookingAtElement(elem, "LookLeft");
			}
        
			else {

                // We're already looking at it, just keep at it

                Agent_KeepLooking();
			}
			
			break;
			
		default:
			return;
			
	}
	
}

// ------------- ISPDTone Page (isptone.htm) Scripts -----------------//

function Agent_ISPDToneAddCommands() {

        var L_ISPDToneAddCommands1_Text = "Tell me what to do &next";
        var L_ISPDToneAddCommands2_Text = "Tell me what to &do if I need to move my computer";
        var L_ISPDToneAddCommands3_Text = "Tell me about this &screen";
        var L_ISPDToneAddCommands4_Text = "Tell me how to &move to the next screen";

        g_AgentCharacter.Commands.Add("Agent_ISPDToneCommand_WhatToDoNext", L_ISPDToneAddCommands1_Text);
        g_AgentCharacter.Commands.Add("Agent_ISPDToneCommand_HowToMoveComputer", L_ISPDToneAddCommands2_Text);
        g_AgentCharacter.Commands.Add("Agent_ISPDToneCommand_AboutThisScreen", L_ISPDToneAddCommands3_Text);
        g_AgentCharacter.Commands.Add("Agent_ISPDToneCommand_HowToMoveOn", L_ISPDToneAddCommands4_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_ISPDToneIntro() {
}

function Agent_ISPDToneCommand_AboutThisScreen() {

        Agent_Play("StartListening");

        var L_ISPDToneIntro1_Text = "Windows could not detect a dial tone.";
        Agent_Speak(L_ISPDToneIntro1_Text);

        Agent_MoveToElement(g.document.all("imgISPDTone"),"Left");

        Agent_Play("Confused");

        var L_ISPDToneIntro2_Text = "There could be several reasons for this.";
        Agent_Speak(L_ISPDToneIntro2_Text);

        Agent_Play("Read");

        var L_ISPDToneIntro3_Text = "First, check to make sure that the phone cable for your computer is correctly connected.";
        Agent_Speak(L_ISPDToneIntro3_Text);

        Agent_Play("ReadContinued");

        var L_ISPDToneIntro4_Text = "Second, make sure that no one is trying to use your phone line right now.";
        Agent_Speak(L_ISPDToneIntro4_Text);

        Agent_Play("ReadContinued");

        var L_ISPDToneIntro5_Text = "Third, your phone may require dialing a number to reach an outside line.";
        Agent_Speak(L_ISPDToneIntro5_Text);

        Agent_Play("ReadReturn");

        Agent_GestureAtElement(g.document.all("edtOutsideLine"),"Left");

        var L_ISPDToneIntro6_Text = "If so, enter it here.";
        Agent_Speak(L_ISPDToneIntro6_Text);

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_ISPDToneIntro7_Text = "Then click the Redial button to try dialing again.";
        Agent_Speak(L_ISPDToneIntro7_Text);

        Agent_Play("Blink");

}

function Agent_ISPDToneCommand_WhatToDoNext() {

        Agent_GestureAtElement(g.document.all("imgDialTone"),"Left");

        var L_ISPDToneWhatToDoNext1_Text = "Check your computer's connection to your phone line,";
        Agent_Speak(L_ISPDToneWhatToDoNext1_Text);

        Agent_Play("Think");

        var L_ISPDToneWhatToDoNext2_Text = "Then check to make sure that your phone line is not already in use,";
        Agent_Speak(L_ISPDToneWhatToDoNext2_Text);

        Agent_GestureAtElement(g.document.all("edtOutsideLine"),"Left");

        var L_ISPDToneWhatToDoNext3_Text = "And, make sure that if you need to dial a number to reach an outside line, it is entered correctly here.";
        Agent_Speak(L_ISPDToneWhatToDoNext3_Text);

        Agent_Play("Explain");

        var L_ISPDToneWhatToDoNext4_Text = "Then click the Redial button to try dialing again.";
        Agent_Speak(L_ISPDToneWhatToDoNext4_Text);

        Agent_Play("Blink");

}

function Agent_ISPDToneCommand_HowToMoveComputer() {

        Agent_Play("Suggest");

        var L_ISPDToneHowToMoveComputer1_Text = "If you need to move your computer to connect it to your phone line,";
        Agent_Speak(L_ISPDToneHowToMoveComputer1_Text);

        Agent_Play("Alert");

        var L_ISPDToneHowToMoveComputer2_Text = "Make sure the power is off!";
        Agent_Speak(L_ISPDToneHowToMoveComputer2_Text);

        Agent_Play("Pleased");

        var L_ISPDToneHowToMoveComputer3_Text = "When you restart your computer, Windows will resume this process where you left off.";
        Agent_Speak(L_ISPDToneHowToMoveComputer3_Text);

        Agent_Play("Blink");

}

function Agent_ISPDToneCommand_HowToMoveOn() {

        Agent_GestureAtElement(g.document.all("imgDialTone"),"Left");

        var L_ISPDToneHowToMoveOn1_Text = "If you have already checked your computer and phone connection,";
        Agent_Speak(L_ISPDToneHowToMoveOn1_Text);

        Agent_Play("Think");

        var L_ISPDToneHowToMoveOn2_Text = "And you have confirmed that your phone line is not in use,";
        Agent_Speak(L_ISPDToneHowToMoveOn2_Text);

        Agent_Play("RestPose");

        var elem = g.document.all("edtOutsideLine");

        Agent_MoveToElement(elem,"Left",0);
        Agent_GestureAtElement(elem,"Left");

        var L_ISPDToneHowToMoveOn3_Text = "And the phone setting for reaching an outside line is correct,";
        Agent_Speak(L_ISPDToneHowToMoveOn3_Text);

        Agent_Play("Explain");

        var L_ISPDToneHowToMoveOn4_Text = "Then click the Redial button to try dialing again.";
        Agent_Speak(L_ISPDToneHowToMoveOn4_Text);

        Agent_Play("Blink");
        Agent_Play("Think");

        var L_ISPDToneHowToMoveOn5_Text = "Or, if you want to continue without redialing,";
        Agent_Speak(L_ISPDToneHowToMoveOn5_Text);

        Agent_Play("RestPose");

        var L_ISPDToneHowToMoveOn6_Text = "Click the Skip button.";
        Agent_Speak(L_ISPDToneHowToMoveOn6_Text);

}


// ------------- ISPCnErr Page (ispcnerr.htm) Scripts -----------------//

function Agent_ISPCnErrAddCommands() {

        var L_ISPCnErrAddCommands1_Text = "Tell me what to do &next";
        var L_ISPCnErrAddCommands2_Text = "Tell me how to &turn off call waiting";
        var L_ISPCnErrAddCommands3_Text = "Tell me about this &screen";
        var L_ISPCnErrAddCommands4_Text = "Tell me how to &move to the next screen";

        g_AgentCharacter.Commands.Add("Agent_ISPCnErrCommand_WhatToDoNext", L_ISPCnErrAddCommands1_Text);
        g_AgentCharacter.Commands.Add("Agent_ISPCnErrCommand_HowToTurnOffCallWaiting", L_ISPCnErrAddCommands2_Text);
        g_AgentCharacter.Commands.Add("Agent_ISPCnErrCommand_AboutThisScreen", L_ISPCnErrAddCommands3_Text);
        g_AgentCharacter.Commands.Add("Agent_ISPCnErrCommand_HowToMoveOn", L_ISPCnErrAddCommands4_Text);

        Agent_AddAssistantanceCommand();
}

function Agent_ISPCnErrIntro() {

}

function Agent_ISPCnErrCommand_AboutThisScreen() {

        Agent_Play("Surprised");

        var L_ISPCnErrIntro1_Text = "Your phone connection to setup your Internet service was interrupted.";
        Agent_Speak(L_ISPCnErrIntro1_Text);

        Agent_MoveToElement(g.document.all("txtBullet1"),"Left");

        Agent_Play("Confused");

        var L_ISPCnErrIntro2_Text = "There could be several reasons for this.";
        Agent_Speak(L_ISPCnErrIntro2_Text);

        Agent_Play("Read");

        var L_ISPCnErrIntro3_Text = "First, you may not have been actively using your connection for an extended period of time and you were automatically disconnected.";
        Agent_Speak(L_ISPCnErrIntro3_Text);

        Agent_Play("ReadContinued");

        var L_ISPCnErrIntro4_Text = "Second, someone may have tried to use your phone line while you were connected.";
        Agent_Speak(L_ISPCnErrIntro4_Text);

        Agent_Play("ReadContinued");

        var L_ISPCnErrIntro5_Text = "Third, if you have call waiting, you may have been interrupted by an incoming call.";
        Agent_Speak(L_ISPCnErrIntro5_Text);

        Agent_Play("ReadReturn");

        Agent_GestureAtElement(g.document.all("Callwait"),"Left");

        var L_ISPCnErrIntro6_Text = "If your phone service includes call waiting, and you know the number to turn it off, enter it here.";
        Agent_Speak(L_ISPCnErrIntro6_Text);

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_ISPCnErrIntro7_Text = "Then click the Redial button to try to reconnect.";
        Agent_Speak(L_ISPCnErrIntro7_Text);

        Agent_Play("Blink");

}

function Agent_ISPCnErrCommand_WhatToDoNext() {

        Agent_GestureAtElement(g.document.all("txtBullet1"),"Left");

        var L_ISPCnErrWhatToDoNext1_Text = "If you have resolved all these potential causes,";
        Agent_Speak(L_ISPCnErrWhatToDoNext1_Text);

        Agent_Play("Think");

        var L_ISPCnErrWhatToDoNext2_Text = "And you want to try reconnecting,";
        Agent_Speak(L_ISPCnErrWhatToDoNext2_Text);

        Agent_Play("Explain");

        var L_ISPCnErrWhatToDoNext3_Text = "Click the Redial button to try again.";
        Agent_Speak(L_ISPCnErrWhatToDoNext3_Text);

        Agent_Play("Blink");

}

function Agent_ISPCnErrCommand_HowToTurnOffCallWaiting() {

        Agent_Play("Explain");

        var L_ISPCnErrHowToTurnOffCallWaiting1_Text = "If you want to turn off your phone's call waiting service, while you are making this connection,";
        Agent_Speak(L_ISPCnErrHowToTurnOffCallWaiting1_Text);

        Agent_GestureAtElement(g.document.all("Callwait"),"Left");

        var L_ISPCnErrHowToTurnOffCallWaiting2_Text = "Enter that number here.";
        Agent_Speak(L_ISPCnErrHowToTurnOffCallWaiting2_Text);

        Agent_Play("Blink");

        Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

        var L_ISPCnErrHowToTurnOffCallWaiting3_Text = "Then, click the Redial button.";
        Agent_Speak(L_ISPCnErrHowToTurnOffCallWaiting3_Text);

        Agent_Play("Blink");

}

function Agent_ISPCnErrCommand_HowToMoveOn() {

        Agent_Play("Explain");

        var L_ISPCnErrHowToMoveOn1_Text = "In order to proceed, you need to choose to reconnect or skip this step.";
        Agent_Speak(L_ISPCnErrHowToMoveOn1_Text);

        Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

        var L_ISPCnErrHowToMoveOn2_Text = "Click the Redial button to try reconnecting,";
        Agent_Speak(L_ISPCnErrHowToMoveOn2_Text);

        Agent_GestureAtElement(g.btnSkip,"TopCenterWidth");

        var L_ISPCnErrHowToMoveOn3_Text = "Or, click the Skip button to continue without retrying.";
        Agent_Speak(L_ISPCnErrHowToMoveOn3_Text);

        Agent_Play("Blink");

}

function Agent_OnISPCnErrGotFocus(elem) {

        Agent_StopAll();

        var dir = "Left";

        Agent_MoveToElement(elem, dir, 0);

        Agent_StartLookingAtElement(elem, "Look" + dir);

}

function Agent_OnISPCnErrKeyDown(elem, keyCode) {

	switch (elem.id) {
		case "Callwait":

			// Is it the Tab (or Shift-Tab) key?

			if (keyCode == 9) {

                // We don't want to start looking in this case
                // because we'll wind up looking at the wrong
                // thing. We will get a GotFocus event as a result
                // of the tab key which will move us along.

                return;
			}

			if (!Agent_IsLooking()) {

                Agent_StopAll();

                Agent_MoveToElement(elem, "Left", 0);
                Agent_StartLookingAtElement(elem, "LookLeft");
			}
			
			else {

                // We're already looking at it, just keep at it

                Agent_KeepLooking();
			}
			
			break;
		
		default:
			return;
			
	}

}

// ------------- ISP HandShake Page (isphdshk.htm) Scripts -----------------//

function Agent_ISPHandShakeAddCommands() {

        var L_ISPHandShakeAddCommands1_Text = "Tell me what to do &next";
        var L_ISPHandShakeAddCommands2_Text = "Tell me about this &screen";
        var L_ISPHandShakeAddCommands3_Text = "Tell me how to &move to the next screen";

        g_AgentCharacter.Commands.Add("Agent_ISPHandShakeCommand_WhatToDoNext", L_ISPHandShakeAddCommands1_Text);
        g_AgentCharacter.Commands.Add("Agent_ISPHandShakeCommand_AboutThisScreen", L_ISPHandShakeAddCommands2_Text);
        g_AgentCharacter.Commands.Add("Agent_ISPHandShakeCommand_HowToMoveOn", L_ISPHandShakeAddCommands3_Text);

        Agent_AddAssistantanceCommand();
}

function Agent_ISPHandShakeIntro() {

}

function Agent_ISPHandShakeCommand_AboutThisScreen() {

        Agent_Play("Decline");

        var L_ISPHandShakeIntro1_Text = "New account services for the Internet service provider you selected are currently unavailable.";
        Agent_Speak(L_ISPHandShakeIntro1_Text);

        Agent_Play("Confused");

        var L_ISPHandShakeIntro2_Text = "I am not sure why.";
        Agent_Speak(L_ISPHandShakeIntro2_Text);

        Agent_Play("Suggest");

        var L_ISPHandShakeIntro3_Text = "However, you can try waiting a few minutes, then redialing,";
        Agent_Speak(L_ISPHandShakeIntro3_Text);

        Agent_Play("RestPose");
        
        var L_ISPHandShakeIntro4_Text = "Or you can skip setting up your Internet service at this time.";
        Agent_Speak(L_ISPHandShakeIntro4_Text);
        
        Agent_Play("Blink");

}

function Agent_ISPHandShakeCommand_WhatToDoNext() {

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_ISPHandShakeWhatToDoNext1_Text = "Wait a few minutes, then click the Redial button.";
        Agent_Speak(L_ISPHandShakeWhatToDoNext1_Text);

        Agent_Play("Think");

        var L_ISPHandShakeWhatToDoNext2_Text = "If you have already tried this a couple times,";
        Agent_Speak(L_ISPHandShakeWhatToDoNext2_Text);
		
		Agent_Play("RestPose");

        var L_ISPHandShakeWhatToDoNext3_Text = "You can click the Skip button to continue without setting up your Internet service at this time.";
        Agent_Speak(L_ISPHandShakeWhatToDoNext3_Text);

        Agent_Play("Blink");

}

function Agent_ISPHandShakeCommand_HowToMoveOn() {

        Agent_Play("Explain");

        var L_ISPHandShakeHowToMoveOn1_Text = "Wait a few minutes,";
        Agent_Speak(L_ISPHandShakeHowToMoveOn1_Text);

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_ISPHandShakeHowToMoveOn2_Text = "Then click the Redial button to try connecting again.";
        Agent_Speak(L_ISPHandShakeHowToMoveOn2_Text);

        Agent_Play("Decline");

        var L_ISPHandShakeHowToMoveOn3_Text = "Or if you have already tried this,";
        Agent_Speak(L_ISPHandShakeHowToMoveOn3_Text);
        
        Agent_Play("Think");

        var L_ISPHandShakeHowToMoveOn4_Text = "You can continue without setting up your Internet service by clicking the Skip button.";
        Agent_Speak(L_ISPHandShakeHowToMoveOn4_Text);

		Agent_Play("Blink");

}

// ------------- ISPIns Page (ispins.htm) Scripts -----------------//

function Agent_ISPInsAddCommands() {

        var L_ISPInsAddCommands1_Text = "Tell me what to do &next";
        var L_ISPInsAddCommands2_Text = "Tell me about this &screen";
        var L_ISPInsAddCommands3_Text = "Tell me how to &move to the next screen";

        g_AgentCharacter.Commands.Add("Agent_ISPInsCommand_WhatToDoNext", L_ISPInsAddCommands1_Text);
        g_AgentCharacter.Commands.Add("Agent_ISPInsCommand_AboutThisScreen", L_ISPInsAddCommands2_Text);
        g_AgentCharacter.Commands.Add("Agent_ISPInsCommand_HowToMoveOn", L_ISPInsAddCommands3_Text);

        Agent_AddAssistantanceCommand();
}

function Agent_ISPInsIntro() {

}

function Agent_ISPInsCommand_AboutThisScreen() {

        Agent_Play("Decline");

        var L_ISPInsIntro1_Text = "I'm sorry. Windows was unable to connect to the Internet through the service provider you selected.";
        Agent_Speak(L_ISPInsIntro1_Text);

        Agent_Play("Confused");

        var L_ISPInsIntro2_Text = "If you experience problems connecting to the Internet with your Web browser or sending and receiving electronic mail,";
        Agent_Speak(L_ISPInsIntro2_Text);

        Agent_Play("Suggest");

        var L_ISPInsIntro3_Text = "Call your service provider's technical support for assistance.";
        Agent_Speak(L_ISPInsIntro3_Text);

        Agent_Play("Blink");

}

function Agent_ISPInsCommand_WhatToDoNext() {

        Agent_Play("Explain");

        var L_ISPInsWhatToDoNext1_Text = "Click the Next button to continue.";
        Agent_Speak(L_ISPInsWhatToDoNext1_Text);

        Agent_Play("Blink");

}

function Agent_ISPInsCommand_HowToMoveOn() {

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_ISPInsHowToMoveOn1_Text = "Just click the Next button.";
        Agent_Speak(L_ISPInsHowToMoveOn1_Text);

        Agent_Play("Blink");

}

// ------------- ISPNoAnw Page (ispnoanw.htm) Scripts -----------------//

function Agent_ISPNoAnwAddCommands() {

        var L_ISPNoAnwAddCommands1_Text = "Tell me what to do &next";
        var L_ISPNoAnwAddCommands2_Text = "Tell me what to do if the &phone number is incorrect";
        var L_ISPNoAnwAddCommands3_Text = "Tell me about this &screen";
        var L_ISPNoAnwAddCommands4_Text = "Tell me how to &move to the next screen";

        g_AgentCharacter.Commands.Add("Agent_ISPNoAnwCommand_WhatToDoNext", L_ISPNoAnwAddCommands1_Text);
        g_AgentCharacter.Commands.Add("Agent_ISPNoAnwCommand_WhatToDoPhoneNumberIncorrect", L_ISPNoAnwAddCommands2_Text);
        g_AgentCharacter.Commands.Add("Agent_ISPNoAnwCommand_AboutThisScreen", L_ISPNoAnwAddCommands3_Text);
        g_AgentCharacter.Commands.Add("Agent_ISPNoAnwCommand_HowToMoveOn", L_ISPNoAnwAddCommands4_Text);

        Agent_AddAssistantanceCommand();
}

function Agent_ISPNoAnwIntro() {

}

function Agent_ISPNoAnwCommand_AboutThisScreen() {

        Agent_Play("Confused");

        var L_ISPNoAnwIntro1_Text = "The phone number we tried to dial did not answer.";
        Agent_Speak(L_ISPNoAnwIntro1_Text);

        Agent_GestureAtElement(g.document.all("edtPhoneNumber"),"Left");

        var L_ISPNoAnwIntro2_Text = "Check to see if the number looks correct.";
        Agent_Speak(L_ISPNoAnwIntro2_Text);

        Agent_Play("Explain");

        var L_ISPNoAnwIntro3_Text = "If it looks OK, wait a few minutes,";
        Agent_Speak(L_ISPNoAnwIntro3_Text);

        Agent_Play("RestPose");

        var L_ISPNoAnwIntro4_Text = "Then click the Redial button to try again.";
        Agent_Speak(L_ISPNoAnwIntro4_Text);

        Agent_Play("Decline");

        var L_ISPNoAnwIntro5_Text = "However, if the number is incorrect,";
        Agent_Speak(L_ISPNoAnwIntro5_Text);

        Agent_GestureAtElement(g.document.all("edtPhoneNumber"),"Left");

        var L_ISPNoAnwIntro6_Text = "Click here and edit it.";
        Agent_Speak(L_ISPNoAnwIntro6_Text);

        Agent_Play("RestPose");

        var L_ISPNoAnwIntro7_Text = "And then click the Redial button.";
        Agent_Speak(L_ISPNoAnwIntro7_Text);

        Agent_Play("Blink");

}

function Agent_ISPNoAnwCommand_WhatToDoNext() {

        Agent_GestureAtElement(g.document.all("edtPhoneNumber"),"Left");

        var L_ISPNoAnwWhatToDoNext1_Text = "If you've checked the phone number here and it looks correct,";
        Agent_Speak(L_ISPNoAnwWhatToDoNext1_Text);

        Agent_Play("Think");

        var L_ISPNoAnwWhatToDoNext2_Text = "And you are ready to try reconnecting,";
        Agent_Speak(L_ISPNoAnwWhatToDoNext2_Text);

        Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

        var L_ISPNoAnwWhatToDoNext3_Text = "Click the Redial button.";
        Agent_Speak(L_ISPNoAnwWhatToDoNext3_Text);

        Agent_Play("Blink");

}

function Agent_ISPNoAnwCommand_WhatToDoPhoneNumberIncorrect() {

        Agent_GestureAtElement(g.document.all("edtPhoneNumber"),"Left");

        var L_ISPNoAnwPhoneNumberIncorrect1_Text = "If the phone number here is not correct,";
        Agent_Speak(L_ISPNoAnwPhoneNumberIncorrect1_Text);

        Agent_Play("Explain");

        var L_ISPNoAnwPhoneNumberIncorrect2_Text = "Click the text box.";
        Agent_Speak(L_ISPNoAnwPhoneNumberIncorrect2_Text);

        Agent_Play("Alert");

        var L_ISPNoAnwPhoneNumberIncorrect3_Text = "A blinking vertical line, known as the insertion point, should appear in the box.";
        Agent_Speak(L_ISPNoAnwPhoneNumberIncorrect3_Text);

        Agent_Play("RestPose");

        var L_ISPNoAnwPhoneNumberIncorrect4_Text = "Whatever you type will be entered at the insertion point.";
        Agent_Speak(L_ISPNoAnwPhoneNumberIncorrect4_Text);

        Agent_Play("Think");

        var L_ISPNoAnwPhoneNumberIncorrect5_Text = "You can move the insertion point in the text box by pressing the Left Arrow or Right Arrow keys on your keyboard.";
        Agent_Speak(L_ISPNoAnwPhoneNumberIncorrect5_Text);

        Agent_Play("Explain");

        var L_ISPNoAnwPhoneNumberIncorrect6_Text = "And you can use the Delete key to remove characters after the insertion point,";
        Agent_Speak(L_ISPNoAnwPhoneNumberIncorrect6_Text);

        Agent_Play("RestPose");

        var L_ISPNoAnwPhoneNumberIncorrect7_Text = "Or use the Backspace key to remove characters before the insertion point.";
        Agent_Speak(L_ISPNoAnwPhoneNumberIncorrect7_Text);

        Agent_Play("Blink");

}

function Agent_ISPNoAnwCommand_HowToMoveOn() {

        Agent_Play("Explain");

        var L_ISPNoAnwHowToMoveOn1_Text = "In order to proceed, you need to choose either to reconnect or to skip setting your Internet service.";
        Agent_Speak(L_ISPNoAnwHowToMoveOn1_Text);

        Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

        var L_ISPNoAnwHowToMoveOn2_Text = "Click the Redial button to try reconnecting,";
        Agent_Speak(L_ISPNoAnwHowToMoveOn2_Text);

        Agent_GestureAtElement(g.btnSkip,"TopCenterWidth");

        var L_ISPNoAnwHowToMoveOn3_Text = "Or, click the Skip button to continue without setting up Internet service.";
        Agent_Speak(L_ISPNoAnwHowToMoveOn3_Text);

        Agent_Play("Blink");

}

function Agent_OnISPNoAnwGotFocus(elem) {

        Agent_StopAll();

        var dir = "Left";

        Agent_MoveToElement(elem, dir, 0);

        Agent_StartLookingAtElement(elem, "Look" + dir);

}

function Agent_OnISPNoAnwKeyDown(elem, keyCode) {

	switch (elem.id) {
		case "edtPhoneNumber":

	        // Is it the Tab (or Shift-Tab) key?

		    if (keyCode == 9) {

                // We don't want to start looking in this case
                // because we'll wind up looking at the wrong
                // thing. We will get a GotFocus event as a result
                // of the tab key which will move us along.

                return;
			}

			if (!Agent_IsLooking()) {

                Agent_StopAll();

                Agent_MoveToElement(elem, "Left", 0);
                Agent_StartLookingAtElement(elem, "LookLeft");
			}
			
			else {

                // We're already looking at it, just keep at it

                Agent_KeepLooking();
			}

			break;
			
		default:
			return;
			
	}
}

// ------------- ISPPhBsy Page (ispphbsy.htm) Scripts -----------------//

function Agent_ISPPhBsyAddCommands() {

        var L_ISPPhBsyAddCommands1_Text = "Tell me what to do &next";
        var L_ISPPhBsyAddCommands2_Text = "Tell me what to do if the &phone number is incorrect";
        var L_ISPPhBsyAddCommands3_Text = "Tell me about this &screen";
        var L_ISPPhBsyAddCommands4_Text = "Tell me how to &move to the next screen";

        g_AgentCharacter.Commands.Add("Agent_ISPPhBsyCommand_WhatToDoNext", L_ISPPhBsyAddCommands1_Text);
        g_AgentCharacter.Commands.Add("Agent_ISPPhBsyCommand_WhatToDoPhoneNumberIncorrect", L_ISPPhBsyAddCommands2_Text);
        g_AgentCharacter.Commands.Add("Agent_ISPPhBsyCommand_AboutThisScreen", L_ISPPhBsyAddCommands3_Text);
        g_AgentCharacter.Commands.Add("Agent_ISPPhBsyCommand_HowToMoveOn", L_ISPPhBsyAddCommands4_Text);

        Agent_AddAssistantanceCommand();
}

function Agent_ISPPhBsyIntro() {

}

function Agent_ISPPhBsyCommand_AboutThisScreen() {

        Agent_Play("Decline");

        var L_ISPPhBsyIntro1_Text = "Windows was unable to connect with the Internet service provider you selected.";
        Agent_Speak(L_ISPPhBsyIntro1_Text);

        Agent_Play("Confused");

        var L_ISPPhBsyIntro2_Text ="The phone line might be busy, or the Internet service provider may be experiencing technical problems.";
        Agent_Speak(L_ISPPhBsyIntro2_Text);

        Agent_GestureAtElement(g.document.all("edtPhoneNumber"),"Left");

        var L_ISPPhBsyIntro3_Text = "Check to see if the number looks correct.";
        Agent_Speak(L_ISPPhBsyIntro3_Text);

        Agent_Play("Explain");

        var L_ISPPhBsyIntro4_Text = "If it looks OK, wait a few minutes,";
        Agent_Speak(L_ISPPhBsyIntro4_Text);

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_ISPPhBsyIntro5_Text = "Then click the Redial button to try dialing again.";
        Agent_Speak(L_ISPPhBsyIntro5_Text);

        Agent_Play("Decline");

        var L_ISPPhBsyIntro6_Text = "However, if the number is incorrect,";
        Agent_Speak(L_ISPPhBsyIntro6_Text);

        Agent_GestureAtElement(g.document.all("edtPhoneNumber"),"Left");

        var L_ISPPhBsyIntro7_Text = "Click here and edit it.";
        Agent_Speak(L_ISPPhBsyIntro7_Text);

        Agent_Play("RestPose");

        var L_ISPPhBsyIntro8_Text = "And then click the Redial button.";
        Agent_Speak(L_ISPPhBsyIntro8_Text);

        Agent_Play("Blink");

}

function Agent_ISPPhBsyCommand_WhatToDoNext() {

        Agent_GestureAtElement(g.document.all("edtPhoneNumber"),"Left");

        var L_ISPPhBsyWhatToDoNext1_Text = "If you've checked the phone number,";
        Agent_Speak(L_ISPPhBsyWhatToDoNext1_Text);

        Agent_Play("Think");

        var L_ISPPhBsyWhatToDoNext2_Text = "And you are ready to try reconnecting,";
        Agent_Speak(L_ISPPhBsyWhatToDoNext2_Text);

        Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

        var L_ISPPhBsyWhatToDoNext3_Text = "Click the Redial button.";
        Agent_Speak(L_ISPPhBsyWhatToDoNext3_Text);

        Agent_Play("Blink");

}

function Agent_ISPPhBsyCommand_WhatToDoPhoneNumberIncorrect() {

        Agent_GestureAtElement(g.document.all("edtPhoneNumber"),"Left");

        var L_ISPPhBsyPhoneNumberIncorrect1_Text = "If the phone number here is not correct,";
        Agent_Speak(L_ISPPhBsyPhoneNumberIncorrect1_Text);

        Agent_Play("Explain");

        var L_ISPPhBsyPhoneNumberIncorrect2_Text = "Click the text box.";
        Agent_Speak(L_ISPPhBsyPhoneNumberIncorrect2_Text);

        Agent_Play("Alert");

        var L_ISPPhBsyPhoneNumberIncorrect3_Text = "A blinking vertical line, known as the insertion point, should appear in the box.";
        Agent_Speak(L_ISPPhBsyPhoneNumberIncorrect3_Text);

        Agent_Play("RestPose");

        var L_ISPPhBsyPhoneNumberIncorrect4_Text = "Whatever you type will be entered at the insertion point.";
        Agent_Speak(L_ISPPhBsyPhoneNumberIncorrect4_Text);

        Agent_Play("Think");

        var L_ISPPhBsyPhoneNumberIncorrect5_Text = "You can move the insertion point in the text box by pressing the Left Arrow or Right Arrow keys on your keyboard.";
        Agent_Speak(L_ISPPhBsyPhoneNumberIncorrect5_Text);

        Agent_Play("Explain");

        var L_ISPPhBsyPhoneNumberIncorrect6_Text = "And you can use the Delete key to remove characters after the insertion point,";
        Agent_Speak(L_ISPPhBsyPhoneNumberIncorrect6_Text);

        Agent_Play("RestPose");

        var L_ISPPhBsyPhoneNumberIncorrect7_Text = "Or use the Backspace key to remove characters before the insertion point.";
        Agent_Speak(L_ISPPhBsyPhoneNumberIncorrect7_Text);

        Agent_Play("Blink");

}

function Agent_ISPPhBsyCommand_HowToMoveOn() {

        Agent_Play("Explain");

        var L_ISPPhBsyHowToMoveOn1_Text = "In order to proceed, you need to choose either reconnecting or skip setting up Internet service at this time.";
        Agent_Speak(L_ISPPhBsyHowToMoveOn1_Text);

        Agent_GestureAtElement(g.btnNext,"TopCenterWidth");

        var L_ISPPhBsyHowToMoveOn2_Text = "Click the Redial button to try reconnecting,";
        Agent_Speak(L_ISPPhBsyHowToMoveOn2_Text);

        Agent_GestureAtElement(g.btnSkip,"TopCenterWidth");

        var L_ISPPhBsyHowToMoveOn3_Text = "Or, click the Skip button to continue without setting up your Internet service.";
        Agent_Speak(L_ISPPhBsyHowToMoveOn3_Text);

        Agent_Play("Blink");

}

function Agent_OnISPPhBsyGotFocus(elem) {

        Agent_StopAll();

        var dir = "Left";

        Agent_MoveToElement(elem, dir, 0);

        Agent_StartLookingAtElement(elem, "Look" + dir);

}

function Agent_OnISPPhBsyKeyDown(elem, keyCode) {

	switch (elem.id) {
		case "edtPhoneNumber":

        // Is it the Tab (or Shift-Tab) key?

	        if (keyCode == 9) {

                // We don't want to start looking in this case
                // because we'll wind up looking at the wrong
                // thing. We will get a GotFocus event as a result
                // of the tab key which will move us along.

                return;
		    }

			if (!Agent_IsLooking()) {

                Agent_StopAll();

                Agent_MoveToElement(elem, "Left", 0);
                Agent_StartLookingAtElement(elem, "LookLeft");
			}

			else {

                // We're already looking at it, just keep at it

                Agent_KeepLooking();
			}
			
			break;
			
		default:
			return;
	
	}
	
}

// --------------- Finish Page (fini.htm) Scripts ---------------- //

function Agent_FinishAddCommands() {

        var L_FinishAddCommands1_Text = "Tell me what to do &next";
        var L_FinishAddCommands2_Text = "Tell me about this &screen";

        g_AgentCharacter.Commands.Add("Agent_FinishCommand_WhatToDoNext", L_FinishAddCommands1_Text);
        g_AgentCharacter.Commands.Add("Agent_FinishCommand_AboutThisScreen", L_FinishAddCommands2_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_FinishIntro() {

        Agent_Play("Congratulate");

        var L_DoneScript1_Text = "Congratulations. You're ready to start using Microsoft Windows!";
        Agent_Speak(L_DoneScript1_Text);

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_DoneScript2_Text = "Just click the Finish button.";
        Agent_Speak(L_DoneScript2_Text);

        if (g_bAgentDoneHide)
                g_AgentCharacter.Hide();

}

function Agent_FinishCommand_WhatToDoNext() {

        Agent_Play("Pleased");

        var L_FinishTellUserWhatToDoNext1_Text = "You've completed this process.";
        Agent_Speak(L_FinishTellUserWhatToDoNext1_Text);

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_FinishTellUserWhatToDoNext2_Text = "Just click the Finish button.";
        Agent_Speak(L_FinishTellUserWhatToDoNext2_Text);

        Agent_Play("Blink");

}

function Agent_FinishCommand_AboutThisScreen() {

        Agent_Play("Congratulate");

        var L_FinishAboutThisScreen1_Text = "Congratulations! You've completed this process!";
        Agent_Speak(L_FinishAboutThisScreen1_Text);

        Agent_Play("Pleased");

        var L_FinishAboutThisScreen2_Text = "Now to start using Windows,";
        Agent_Speak(L_FinishAboutThisScreen2_Text);

        Agent_Play("Explain");

        var L_FinishAboutThisScreen3_Text = "Just click the Finish button.";
        Agent_Speak(L_FinishAboutThisScreen3_Text);

}

// --------------- Mouse Tutorial Page (mouse.htm)Scripts ----------------//

function Agent_MouseTutAddCommands() {

        var L_MouseTutMenuCommand1_Text = "Tell me what to do &next";
        var L_MouseTutMenuCommand2_Text = "Tell me about this &screen";
        var L_MouseTutMenuCommand3_Text = "Tell me how to &move to the next screen";

        // NOTE NOTE NOTE!!! The command name (i.e. the first parameter)
        // MUST be equal to the name of the function that handles the
        // command.

        g_AgentCharacter.Commands.Add("Agent_OnMouseTutTellMeWhatToDoNext", L_MouseTutMenuCommand1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutTellMeAboutThisScreen", L_MouseTutMenuCommand2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutTellMeHowToMoveToNextScreen", L_MouseTutMenuCommand3_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_MouseTutIntro() {
        // no code for now
}

function Agent_OnMouseTutTellMeWhatToDoNext() {

        Agent_GestureAtElement(g.btnNext, "Left");

        var L_MouseTutIntroTellMeWhatToDoNext1_Text = "To begin, click the Tutorial button.";
        Agent_Speak(L_MouseTutIntroTellMeWhatToDoNext1_Text);

        Agent_Play("Blink");

}

function Agent_OnMouseTutTellMeAboutThisScreen() {

        Agent_Play("Explain");

        var L_MouseTutTellMeAboutThisScreen1_Text = "This is the beginning of a set of screens to help you learn how to use your computer's mouse.";
        Agent_Speak(L_MouseTutTellMeAboutThisScreen1_Text);

        Agent_Play("Pleased");

        var L_MouseTutTellMeAboutThisScreen2_Text = "You can choose to go through this tutorial,";
        Agent_Speak(L_MouseTutTellMeAboutThisScreen2_Text);

        Agent_Play("Think");

        var L_MouseTutTellMeAboutThisScreen3_Text = "Or you can skip it if you are already comfortable with using the mouse.";
        Agent_Speak(L_MouseTutTellMeAboutThisScreen3_Text);

        Agent_Play("Blink");

}

function Agent_OnMouseTutTellMeHowToMoveToNextScreen() {

        Agent_GestureAtElement(g.btnNext, "Left");

        var L_MouseTutIntroTellMeHowToMoveToNextScreen1_Text = "To begin, click the Tutorial button.";
        Agent_Speak(L_MouseTutIntroTellMeHowToMoveToNextScreen1_Text);

        Agent_GestureAtElement(g.btnSkip, "TopCenterWidth");

        var L_MouseTutIntroTellMeHowToMoveToNextScreen2_Text = "Or click Next to skip this tutorial.";
        Agent_Speak(L_MouseTutIntroTellMeHowToMoveToNextScreen2_Text);

        Agent_Play("Blink");

}

// --------------- mouse_a.htm Page Scripts ----------------//

function Agent_MouseTutAAddCommands() {

        var L_MouseTutAMenuCommand1_Text = "Tell me what to do &next";
        var L_MouseTutAMenuCommand2_Text = "Tell me about this &screen";
        var L_MouseTutAMenuCommand3_Text = "Tell me how to &move to the next screen";

        // NOTE NOTE NOTE!!! The command name (i.e. the first parameter)
        // MUST be equal to the name of the function that handles the
        // command.

        g_AgentCharacter.Commands.Add("Agent_OnMouseTutATellMeWhatToDoNext", L_MouseTutAMenuCommand1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutATellMeAboutThisScreen", L_MouseTutAMenuCommand2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutATellMeHowToMoveToNextScreen", L_MouseTutAMenuCommand3_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_MouseTutAIntro() {
        // no code for now
}

function Agent_OnMouseTutATellMeWhatToDoNext() {

        Agent_Play("RestPose");

        var L_MouseTutAWhatToDoNext1_Text = "Try moving the mouse around and see how it moves the pointer on your screen.";
        Agent_Speak(L_MouseTutAWhatToDoNext1_Text);

        Agent_Play("Alert");

        var L_MouseTutAWhatToDoNext2_Text = "Make sure you move across a flat surface.";
        Agent_Speak(L_MouseTutAWhatToDoNext2_Text);

        Agent_Play("Blink");

}

function Agent_OnMouseTutATellMeAboutThisScreen() {

        if (g.document.dir == "rtl") 
			Agent_GestureAtElement(g.document.all("image"), "LeftCenter");
		else
			Agent_GestureAtElement(g.document.all("image"), "RightCenter");

        var L_MouseTutATellMeAboutThisScreen1_Text = "This screen shows you how to use your mouse to move the pointer on the screen.";
        Agent_Speak(L_MouseTutATellMeAboutThisScreen1_Text);

        Agent_Play("Explain");

        var L_MouseTutATellMeAboutThisScreen2_Text = "Just move the mouse left or right, or toward or away from your computer.";
        Agent_Speak(L_MouseTutATellMeAboutThisScreen2_Text);

        Agent_Play("Pleased");

        var L_MouseTutATellMeAboutThisScreen3_Text = "Try it yourself!";
        Agent_Speak(L_MouseTutATellMeAboutThisScreen3_Text);

        Agent_Play("Blink");

}

function Agent_OnMouseTutATellMeHowToMoveToNextScreen() {

        MouseTut_HowToMoveToNextScreen();

}

// --------------- mouse_b.htm Page Scripts ----------------//

function Agent_MouseTutBAddCommands() {

        var L_MouseTutBMenuCommand1_Text = "Tell me what to do &next";
        var L_MouseTutBMenuCommand2_Text = "Tell me about this &screen";
        var L_MouseTutBMenuCommand3_Text = "Tell me how to &move to the next screen";

        // NOTE NOTE NOTE!!! The command name (i.e. the first parameter)
        // MUST be equal to the name of the function that handles the
        // command.

        g_AgentCharacter.Commands.Add("Agent_OnMouseTutBTellMeWhatToDoNext", L_MouseTutBMenuCommand1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutBTellMeAboutThisScreen", L_MouseTutBMenuCommand2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutBTellMeHowToMoveToNextScreen", L_MouseTutBMenuCommand3_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_MouseTutBIntro() {
        // no code for now
}

function Agent_OnMouseTutBTellMeWhatToDoNext() {

        Agent_Play("RestPose");

        var L_MouseTutBWhatToDoNext1_Text = "Try picking up your mouse and moving it to another location.";
        Agent_Speak(L_MouseTutBWhatToDoNext1_Text);

        Agent_Play("Explain");

        var L_MouseTutBWhatToDoNext2_Text = "Then put it back down and move it around again.";
        Agent_Speak(L_MouseTutBWhatToDoNext2_Text);

        Agent_Play("Blink");

}

function Agent_OnMouseTutBTellMeAboutThisScreen() {

        Agent_Play("Explain");

        var L_MouseTutBTellMeAboutThisScreen1_Text = "This screen shows you how to adjust the mouse if you run out of room.";
        Agent_Speak(L_MouseTutBTellMeAboutThisScreen1_Text);

        if (g.document.dir == "rtl") 
			Agent_GestureAtElement(g.document.all("image"), "LeftCenter");
		else
			Agent_GestureAtElement(g.document.all("image"), "RightCenter");

        var L_MouseTutBTellMeAboutThisScreen2_Text = "Just pick the mouse up and move it to a more comfortable spot.";
        Agent_Speak(L_MouseTutBTellMeAboutThisScreen2_Text);

        Agent_Play("RestPose");

        var L_MouseTutBTellMeAboutThisScreen3_Text = "When you put it back down and move it, the pointer follows your movements.";
        Agent_Speak(L_MouseTutBTellMeAboutThisScreen3_Text);

        Agent_Play("Alert");

        var L_MouseTutBTellMeAboutThisScreen4_Text = "Notice that the pointer moves only when you move the mouse across a flat surface!";
        Agent_Speak(L_MouseTutBTellMeAboutThisScreen4_Text);

        Agent_Play("Blink");

}

function Agent_OnMouseTutBTellMeHowToMoveToNextScreen() {

        MouseTut_HowToMoveToNextScreen();

}

// --------------- mouse_c.htm Page Scripts ----------------//

function Agent_MouseTutCAddCommands() {

        var L_MouseTutCMenuCommand1_Text = "Tell me what to do &next";
        var L_MouseTutCMenuCommand2_Text = "Tell me about this &screen";
        var L_MouseTutCMenuCommand3_Text = "Tell me how to &move to the next screen";

        // NOTE NOTE NOTE!!! The command name (i.e. the first parameter)
        // MUST be equal to the name of the function that handles the
        // command.

        g_AgentCharacter.Commands.Add("Agent_OnMouseTutCTellMeWhatToDoNext", L_MouseTutCMenuCommand1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutCTellMeAboutThisScreen", L_MouseTutCMenuCommand2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutCTellMeHowToMoveToNextScreen", L_MouseTutCMenuCommand3_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_MouseTutCIntro() {
        // no code for now
}

function Agent_OnMouseTutCTellMeWhatToDoNext() {

        Agent_Play("RestPose");

        var L_MouseTutCWhatToDoNext1_Text = "Try moving the mouse to move the pointer over the graphic buttons on this screen.";
        Agent_Speak(L_MouseTutCWhatToDoNext1_Text);

        Agent_Play("Blink");

}

function Agent_OnMouseTutCTellMeAboutThisScreen() {

        Agent_Play("Explain");

        var L_MouseTutCTellMeAboutThisScreen1_Text = "This screen enables you to practice moving the pointer with your mouse.";
        Agent_Speak(L_MouseTutCTellMeAboutThisScreen1_Text);

        Agent_GestureAtElement(g.document.all("toolbar"), "LeftCenter");

        var L_MouseTutCTellMeAboutThisScreen2_Text = "Use your mouse to move the pointer over these graphic buttons.";
        Agent_Speak(L_MouseTutCTellMeAboutThisScreen2_Text);

        Agent_Play("Alert");

        var L_MouseTutCTellMeAboutThisScreen3_Text = "Notice that when you move the pointer over the button it changes its appearance!";
        Agent_Speak(L_MouseTutCTellMeAboutThisScreen3_Text);

        Agent_Play("Explain");

        var L_MouseTutCTellMeAboutThisScreen4_Text = "The button returns to its original appearance when you move the pointer off its image.";
        Agent_Speak(L_MouseTutCTellMeAboutThisScreen4_Text);

        Agent_Play("Blink");

}

function Agent_OnMouseTutCTellMeHowToMoveToNextScreen() {

        MouseTut_HowToMoveToNextScreen();

}

// --------------- mouse_d.htm Page Scripts ----------------//

function Agent_MouseTutDAddCommands() {

        var L_MouseTutDMenuCommand1_Text = "Tell me what to do &next";
        var L_MouseTutDMenuCommand2_Text = "Tell me about this &screen";
        var L_MouseTutDMenuCommand3_Text = "Tell me how to &move to the next screen";

        // NOTE NOTE NOTE!!! The command name (i.e. the first parameter)
        // MUST be equal to the name of the function that handles the
        // command.

        g_AgentCharacter.Commands.Add("Agent_OnMouseTutDTellMeWhatToDoNext", L_MouseTutDMenuCommand1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutDTellMeAboutThisScreen", L_MouseTutDMenuCommand2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutDTellMeHowToMoveToNextScreen", L_MouseTutDMenuCommand3_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_MouseTutDIntro() {
        // no code for now
}

function Agent_OnMouseTutDTellMeWhatToDoNext() {

        Agent_Play("RestPose");

        var L_MouseTutDWhatToDoNext1_Text = "Try clicking your mouse left button.";
        Agent_Speak(L_MouseTutDWhatToDoNext1_Text);

        Agent_Play("Blink");

}

function Agent_OnMouseTutDTellMeAboutThisScreen() {

        Agent_Play("Explain");

        var L_MouseTutDTellMeAboutThisScreen1_Text = "This part of the mouse tutorial is about learning to click the mouse.";
        Agent_Speak(L_MouseTutDTellMeAboutThisScreen1_Text);

        var elem = g.document.all("image");

        Agent_MoveToElement(elem, "LeftCenter");

        var L_MouseTutDTellMeAboutThisScreen2_Text = "To select an item on the screen, use the mouse to move the pointer over the item,";
        Agent_Speak(L_MouseTutDTellMeAboutThisScreen2_Text);

        Agent_GestureAtElement(g.document.all("image"), "LeftCenter");

        var L_MouseTutDTellMeAboutThisScreen3_Text = "Then press and release the mouse button like you see here.";
        Agent_Speak(L_MouseTutDTellMeAboutThisScreen3_Text);

        Agent_Play("Pleased");

        var L_MouseTutDTellMeAboutThisScreen4_Text = "This is called clicking!";
        Agent_Speak(L_MouseTutDTellMeAboutThisScreen4_Text);

        Agent_Play("Blink");

}

function Agent_OnMouseTutDTellMeHowToMoveToNextScreen() {

        MouseTut_HowToMoveToNextScreen();

}

// --------------- mouse_e.htm Page Scripts ----------------//

function Agent_MouseTutEAddCommands() {

        var L_MouseTutEMenuCommand1_Text = "Tell me what to do &next";
        var L_MouseTutEMenuCommand2_Text = "Tell me about this &screen";
        var L_MouseTutEMenuCommand3_Text = "Tell me how to &move to the next screen";

        // NOTE NOTE NOTE!!! The command name (i.e. the first parameter)
        // MUST be equal to the name of the function that handles the
        // command.

        g_AgentCharacter.Commands.Add("Agent_OnMouseTutETellMeWhatToDoNext", L_MouseTutEMenuCommand1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutETellMeAboutThisScreen", L_MouseTutEMenuCommand2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutETellMeHowToMoveToNextScreen", L_MouseTutEMenuCommand3_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_MouseTutEIntro() {
        // no code for now
}

function Agent_OnMouseTutETellMeWhatToDoNext() {

        Agent_Play("RestPose");

        var L_MouseTutEWhatToDoNext1_Text = "Practice clicking your mouse left button on the graphic buttons on this screen.";
        Agent_Speak(L_MouseTutEWhatToDoNext1_Text);

        Agent_Play("Blink");

}

function Agent_OnMouseTutETellMeAboutThisScreen() {

        Agent_Play("Explain");

        var L_MouseTutETellMeAboutThisScreen1_Text = "This screen enables you to practice clicking with your mouse.";
        Agent_Speak(L_MouseTutETellMeAboutThisScreen1_Text);

        Agent_GestureAtElement(g.document.all("toolbar"), "LeftCenter");

        var L_MouseTutETellMeAboutThisScreen2_Text = "Use your mouse to point to one of these graphic buttons.";
        Agent_Speak(L_MouseTutETellMeAboutThisScreen2_Text);

        Agent_Play("Alert");

        var L_MouseTutETellMeAboutThisScreen3_Text = "And click the left mouse button.";
        Agent_Speak(L_MouseTutETellMeAboutThisScreen3_Text);

        Agent_Play("Explain");

        var L_MouseTutETellMeAboutThisScreen4_Text = "Then try it with the other graphic buttons.";
        Agent_Speak(L_MouseTutETellMeAboutThisScreen4_Text);

        Agent_Play("Blink");

}

function Agent_OnMouseTutETellMeHowToMoveToNextScreen() {

        MouseTut_HowToMoveToNextScreen();

}

function Agent_OnMouseTutEElementClick(elem) {

        Agent_MoveToElement(elem, "TopCenterWidth", 0);

        Agent_StartLookingAtElement(elem, "LookDown");

}

// --------------- mouse_f.htm Page Scripts ----------------//

function Agent_MouseTutFAddCommands() {

        var L_MouseTutFMenuCommand1_Text = "Tell me what to do &next";
        var L_MouseTutFMenuCommand2_Text = "Tell me about this &screen";
        var L_MouseTutFMenuCommand3_Text = "Tell me how to &move to the next screen";

        // NOTE NOTE NOTE!!! The command name (i.e. the first parameter)
        // MUST be equal to the name of the function that handles the
        // command.

        g_AgentCharacter.Commands.Add("Agent_OnMouseTutFTellMeWhatToDoNext", L_MouseTutFMenuCommand1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutFTellMeAboutThisScreen", L_MouseTutFMenuCommand2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutFTellMeHowToMoveToNextScreen", L_MouseTutFMenuCommand3_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_MouseTutFIntro() {
        // no code for now
}

function Agent_OnMouseTutFTellMeWhatToDoNext() {

        MouseTut_WhatToDoNext()

}

function Agent_OnMouseTutFTellMeAboutThisScreen() {

        Agent_Play("Pleased");

        var L_MouseTutFTellMeAboutThisScreen1_Text = "Great job!";
        Agent_Speak(L_MouseTutFTellMeAboutThisScreen1_Text);

        Agent_Play("Explain");

        var L_MouseTutFTellMeAboutThisScreen2_Text = "So far you've learned how to point and click with your mouse.";
        Agent_Speak(L_MouseTutFTellMeAboutThisScreen2_Text);

        Agent_Play("RestPose");

        var L_MouseTutFTellMeAboutThisScreen3_Text = "Now you will practice these skills to interact with other elements you will find in Windows or on Web pages.";
        Agent_Speak(L_MouseTutFTellMeAboutThisScreen3_Text);

        Agent_Play("Alert");

        var L_MouseTutFTellMeAboutThisScreen4_Text = "Click the Next button when you are ready to move on.";
        Agent_Speak(L_MouseTutFTellMeAboutThisScreen4_Text);

        Agent_Play("Blink");

}

function Agent_OnMouseTutFTellMeHowToMoveToNextScreen() {

        MouseTut_HowToMoveToNextScreen();

}

// --------------- mouse_g.htm Page Scripts ----------------//

function Agent_MouseTutGAddCommands() {

        var L_MouseTutGMenuCommand1_Text = "Tell me what to do &next";
        var L_MouseTutGMenuCommand2_Text = "Tell me about this &screen";
        var L_MouseTutGMenuCommand3_Text = "Tell me how to &move to the next screen";

        // NOTE NOTE NOTE!!! The command name (i.e. the first parameter)
        // MUST be equal to the name of the function that handles the
        // command.

        g_AgentCharacter.Commands.Add("Agent_OnMouseTutGTellMeWhatToDoNext", L_MouseTutGMenuCommand1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutGTellMeAboutThisScreen", L_MouseTutGMenuCommand2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutGTellMeHowToMoveToNextScreen", L_MouseTutGMenuCommand3_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_OnMouseTutGPreDisplayMenu() {

        if (g.btnNext.disabled) {

                var L_MouseTutGMenuCommand4_Text = "Tell me &why the Next button isn't available";

                try {
                        g_AgentCharacter.Commands.Insert("Agent_OnMouseTutGWhyNextDisabled","Agent_OnMouseTutGTellMeHowToMoveToNextScreen",false,L_MouseTutGMenuCommand4_Text);
                }
                catch (e) {
                }

        }

        else {

                try {
                        g_AgentCharacter.Commands.Remove("Agent_OnMouseTutGWhyNextDisabled");
                }
                catch (e) {
                }

        }

}

function Agent_OnMouseTutGWhyNextDisabled() {

        Agent_Play("Explain");

        var L_MouseTutGWhyNextNotAvailable1_Text = "The Next button is not available because you have not yet chosen a city.";
        Agent_Speak(L_MouseTutGWhyNextNotAvailable1_Text);

		Agent_GestureAtElement(g.document.all("selCity"),"LeftCenter");

        var L_MouseTutGWhyNextNotAvailable2_Text = "You must first click one of these cities.";
        Agent_Speak(L_MouseTutGWhyNextNotAvailable2_Text);

		Agent_MoveToElement((g.btnNext),"TopCenterWidth");

        Agent_Play("Explain");

        var L_MouseTutGWhyNextNotAvailable3_Text = "Then you will be able to click the Next button to go on.";
        Agent_Speak(L_MouseTutGWhyNextNotAvailable3_Text);

        Agent_Play("Blink");

}

function Agent_MouseTutGIntro() {
        // no code for now
}

function Agent_OnMouseTutGTellMeWhatToDoNext() {
		
		if (g.document.dir == "rtl") 
			Agent_GestureAtElement(g.document.all("selCity"), "LeftCenter");
		else
			Agent_GestureAtElement(g.document.all("selCity"), "RightCenter");

        var L_MouseTutGWhatToDoNext1_Text = "Click on the up and down arrows to scroll through the list of cities.";
        Agent_Speak(L_MouseTutGWhatToDoNext1_Text);

		if (g.document.dir == "rtl")
			Agent_Play("RestPose");
		else
			Agent_GestureAtElement(g.document.all("selCity"), "LeftCenter");

        var L_MouseTutGWhatToDoNext2_Text = "Then select a city by clicking its name.";
        Agent_Speak(L_MouseTutGWhatToDoNext2_Text);

        Agent_Play("Pleased");

        var L_MouseTutGWhatToDoNext3_Text = "Then try clicking other cities in the list!";
        Agent_Speak(L_MouseTutGWhatToDoNext3_Text);

        Agent_MoveToElement(document.all("AssistImg"),"BottomCenterWidthExactBottom");
		Agent_Play("Blink");

}

function Agent_OnMouseTutGTellMeAboutThisScreen() {

        Agent_Play("Pleased");

        var L_MouseTutGTellMeAboutThisScreen1_Text = "On this screen you can practice clicking to select an item from a list.";
        Agent_Speak(L_MouseTutGTellMeAboutThisScreen1_Text);

        Agent_GestureAtElement(g.document.all("selCity"), "LeftCenter");

        var L_MouseTutGTellMeAboutThisScreen2_Text = "When you click a city from this list,";
        Agent_Speak(L_MouseTutGTellMeAboutThisScreen2_Text);
		
        if (g.document.dir == "rtl") 
			Agent_GestureAtElement(g.document.all("imgTable"), "LeftCenter");
		else
			Agent_GestureAtElement(g.document.all("imgTable"), "RightCenter");

        var L_MouseTutGTellMeAboutThisScreen3_Text = "Its picture will appear here.";
        Agent_Speak(L_MouseTutGTellMeAboutThisScreen3_Text);

        Agent_Play("Blink");

}

function Agent_OnMouseTutGTellMeHowToMoveToNextScreen() {

        if (g.btnNext.disabled) {

                Agent_GestureAtElement(g.document.all("selCity"), "LeftCenter");

                var L_MouseTutGHowToMoveToNextScreen1_Text = "You need to click a city here,";
                Agent_Speak(L_MouseTutGHowToMoveToNextScreen1_Text);

                Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

                var L_MouseTutGHowToMoveToNextScreen2_Text = "Then click the Next button.";
                Agent_Speak(L_MouseTutGHowToMoveToNextScreen2_Text);
                
                Agent_Play("Blink");

        }

        else
                MouseTut_HowToMoveToNextScreen();

}


// --------------- mouse_h.htm Page Scripts ----------------//

function Agent_MouseTutHAddCommands() {

        var L_MouseTutHMenuCommand1_Text = "Tell me what to do &next";
        var L_MouseTutHMenuCommand2_Text = "Tell me about this &screen";
        var L_MouseTutHMenuCommand3_Text = "Tell me how to &move to the next screen";

        // NOTE NOTE NOTE!!! The command name (i.e. the first parameter)
        // MUST be equal to the name of the function that handles the
        // command.

        g_AgentCharacter.Commands.Add("Agent_OnMouseTutHTellMeWhatToDoNext", L_MouseTutHMenuCommand1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutHTellMeAboutThisScreen", L_MouseTutHMenuCommand2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutHTellMeHowToMoveToNextScreen", L_MouseTutHMenuCommand3_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_MouseTutHIntro() {
        // no code for now
}

function Agent_OnMouseTutHTellMeWhatToDoNext() {

        Agent_GestureAtElement(g.document.all("bwsel"), "Left");

        var L_MouseTutHWhatToDoNext1_Text = "Select one of the options by clicking the circle next to it.";
        Agent_Speak(L_MouseTutHWhatToDoNext1_Text);

        Agent_Play("Explain");

        var L_MouseTutHWhatToDoNext2_Text = "This will change how the picture appears.";
        Agent_Speak(L_MouseTutHWhatToDoNext2_Text);

        Agent_Play("Pleased");

        var L_MouseTutHWhatToDoNext3_Text = "Then try clicking the other option!";
        Agent_Speak(L_MouseTutHWhatToDoNext3_Text);
        
        Agent_MoveToElement(document.all("AssistImg"), "BottomCenterWidthExactBottom");

        Agent_Play("Blink");

}

function Agent_OnMouseTutHTellMeAboutThisScreen() {

        Agent_Play("Pleased");

        var L_MouseTutHTellMeAboutThisScreen1_Text = "On this screen you can practice how to select an option when only a single choice can be set at a time.";
        Agent_Speak(L_MouseTutHTellMeAboutThisScreen1_Text);

        Agent_GestureAtElement(g.document.all("bwsel"), "Left");

        var L_MouseTutHTellMeAboutThisScreen2_Text = "When you click the circles here,";
        Agent_Speak(L_MouseTutHTellMeAboutThisScreen2_Text);

        if (g.document.dir == "rtl") 
			Agent_GestureAtElement(g.document.all("cityImg"), "LeftCenter");
        else
			Agent_GestureAtElement(g.document.all("cityImg"), "RightCenter");

        var L_MouseTutHTellMeAboutThisScreen3_Text = "It changes the way the picture here appears.";
        Agent_Speak(L_MouseTutHTellMeAboutThisScreen3_Text);
        
        Agent_MoveToElement(document.all("AssistImg"), "BottomCenterWidthExactBottom");

        Agent_Play("Blink");

}

function Agent_OnMouseTutHTellMeHowToMoveToNextScreen() {

        MouseTut_HowToMoveToNextScreen();

}

// --------------- mouse_i.htm Page Scripts ----------------//

function Agent_MouseTutIAddCommands() {

        var L_MouseTutIMenuCommand1_Text = "Tell me what to do &next";
        var L_MouseTutIMenuCommand2_Text = "Tell me about this &screen";
        var L_MouseTutIMenuCommand3_Text = "Tell me how to &move to the next screen";

        // NOTE NOTE NOTE!!! The command name (i.e. the first parameter)
        // MUST be equal to the name of the function that handles the
        // command.

        g_AgentCharacter.Commands.Add("Agent_OnMouseTutITellMeWhatToDoNext", L_MouseTutIMenuCommand1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutITellMeAboutThisScreen", L_MouseTutIMenuCommand2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutITellMeHowToMoveToNextScreen", L_MouseTutIMenuCommand3_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_MouseTutIIntro() {
        // no code for now
}

function Agent_OnMouseTutITellMeWhatToDoNext() {

		Agent_GestureAtElement(g.document.all("mattesel"), "Left");

        var L_MouseTutIWhatToDoNext1_Text = "Click one or more of the options here and see the effect on the picture.";
        Agent_Speak(L_MouseTutIWhatToDoNext1_Text);

        Agent_Play("Pleased");

        var L_MouseTutIWhatToDoNext2_Text = "Click an option again to clear the option.";
        Agent_Speak(L_MouseTutIWhatToDoNext2_Text);

        Agent_MoveToElement(document.all("AssistImg"), "BottomCenterWidthExactBottom");

        Agent_Play("Blink");

}

function Agent_OnMouseTutITellMeAboutThisScreen() {

        Agent_Play("Pleased");

        var L_MouseTutITellMeAboutThisScreen1_Text = "Sometimes you can select multiple options in a set of choices.";
        Agent_Speak(L_MouseTutITellMeAboutThisScreen1_Text);

        Agent_Play("Explain");

        var L_MouseTutITellMeAboutThisScreen2_Text = "On this screen you can choose different display styles for your picture.";
        Agent_Speak(L_MouseTutITellMeAboutThisScreen2_Text);

		Agent_GestureAtElement(g.document.all("mattesel"), "Left");

        var L_MouseTutITellMeAboutThisScreen3_Text = "Just click the boxes next to the options here.";
        Agent_Speak(L_MouseTutITellMeAboutThisScreen3_Text);

        Agent_MoveToElement(document.all("AssistImg"), "BottomCenterWidthExactBottom");

        Agent_Play("Blink");

}

function Agent_OnMouseTutITellMeHowToMoveToNextScreen() {

        MouseTut_HowToMoveToNextScreen();

}

// --------------- mouse_j.htm Page Scripts ----------------//

function Agent_MouseTutJAddCommands() {

        var L_MouseTutJMenuCommand1_Text = "Tell me what to do &next";
        var L_MouseTutJMenuCommand2_Text = "Tell me about this &screen";
        var L_MouseTutJMenuCommand3_Text = "Tell me how to &move to the next screen";

        // NOTE NOTE NOTE!!! The command name (i.e. the first parameter)
        // MUST be equal to the name of the function that handles the
        // command.

        g_AgentCharacter.Commands.Add("Agent_OnMouseTutJTellMeWhatToDoNext", L_MouseTutJMenuCommand1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutJTellMeAboutThisScreen", L_MouseTutJMenuCommand2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutJTellMeHowToMoveToNextScreen", L_MouseTutJMenuCommand3_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_MouseTutJIntro() {
        // no code for now
}

function Agent_OnMouseTutJTellMeWhatToDoNext() {

        if (g.document.dir == "rtl")
			Agent_GestureAtElement(g.document.all("caption"), "Left");
		else
			Agent_GestureAtElement(g.document.all("CaptionLabel"), "Left");

        var L_MouseTutJWhatToDoNext1_Text = "Click the box here,";
        Agent_Speak(L_MouseTutJWhatToDoNext1_Text);

        Agent_Play("Pleased");

        var L_MouseTutJWhatToDoNext2_Text = "And then type the text you want to appear as your caption.";
        Agent_Speak(L_MouseTutJWhatToDoNext2_Text);

        Agent_Play("Blink");

}

function Agent_OnMouseTutJTellMeAboutThisScreen() {

        Agent_Play("Pleased");

        var L_MouseTutJTellMeAboutThisScreen1_Text = "Sometimes you can personalize a choice with your own words.";
        Agent_Speak(L_MouseTutJTellMeAboutThisScreen1_Text);

        Agent_Play("Explain");

        var L_MouseTutJTellMeAboutThisScreen2_Text = "On this screen you can type in a caption for your picture.";
        Agent_Speak(L_MouseTutJTellMeAboutThisScreen2_Text);

        if (g.document.dir == "rtl")
			Agent_GestureAtElement(g.document.all("caption"), "Left");
		else
			Agent_GestureAtElement(g.document.all("CaptionLabel"), "Left");

        var L_MouseTutJTellMeAboutThisScreen3_Text = "Just click the box here and type in your caption.";
        Agent_Speak(L_MouseTutJTellMeAboutThisScreen3_Text);

        Agent_Play("Blink");

}

function Agent_OnMouseTutJTellMeHowToMoveToNextScreen() {

        MouseTut_HowToMoveToNextScreen();

}

// --------------- mouse_k.htm Page Scripts ----------------//

function Agent_MouseTutKAddCommands() {

        var L_MouseTutKMenuCommand1_Text = "Tell me what to do &next";
        var L_MouseTutKMenuCommand2_Text = "Tell me about this &screen";
        var L_MouseTutKMenuCommand3_Text = "Tell me how to &move to the next screen";

        // NOTE NOTE NOTE!!! The command name (i.e. the first parameter)
        // MUST be equal to the name of the function that handles the
        // command.

        g_AgentCharacter.Commands.Add("Agent_OnMouseTutKTellMeWhatToDoNext", L_MouseTutKMenuCommand1_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutKTellMeAboutThisScreen", L_MouseTutKMenuCommand2_Text);
        g_AgentCharacter.Commands.Add("Agent_OnMouseTutKTellMeHowToMoveToNextScreen", L_MouseTutKMenuCommand3_Text);

        Agent_AddAssistantanceCommand();

}

function Agent_MouseTutKIntro() {
        // no code for now
}

function Agent_OnMouseTutKTellMeWhatToDoNext() {

        Agent_Play("Pleased");

        var L_MouseTutKWhatToDoNext1_Text = "Congratulations! You have completed this mouse tutorial!";
        Agent_Speak(L_MouseTutKWhatToDoNext1_Text);

        Agent_Play("Explain");

        var L_MouseTutKWhatToDoNext2_Text = "Click the Next button to go on to the next screen.";
        Agent_Speak(L_MouseTutKWhatToDoNext2_Text);

        Agent_Play("Blink");

}

function Agent_OnMouseTutKTellMeAboutThisScreen() {

        Agent_Play("Pleased");

        var L_MouseTutKTellMeAboutThisScreen1_Text = "Good job! Your vacation picture is finished!";
        Agent_Speak(L_MouseTutKTellMeAboutThisScreen1_Text);

        Agent_Play("Explain");

        var L_MouseTutKTellMeAboutThisScreen2_Text = "You have completed the mouse tutorial.";
        Agent_Speak(L_MouseTutKTellMeAboutThisScreen2_Text);

        Agent_Play("Suggest");

        var L_MouseTutKTellMeAboutThisScreen3_Text = "For a more in-depth mouse tutorial that covers skills such as dragging, resizing, and using the right mouse button, see Help when Windows first starts.";
        Agent_Speak(L_MouseTutKTellMeAboutThisScreen3_Text);

        Agent_Play("Blink");

}

function Agent_OnMouseTutKTellMeHowToMoveToNextScreen() {

        MouseTut_HowToMoveToNextScreen();

}

//------------- general mouse tutorial functions ---------------//

function MouseTut_WhatToDoNext() {

        Agent_Play("Explain");

        var L_MouseTutTellMeWhatToDoNext1_Text = "Just click the Next button to proceed to the next screen,";
        Agent_Speak(L_MouseTutTellMeWhatToDoNext1_Text);

        Agent_Play("RestPose");

        var L_MouseTutTellMeWhatToDoNext2_Text = "Or click the Skip button to skip the rest of this tutorial.";
        Agent_Speak(L_MouseTutTellMeWhatToDoNext2_Text);

        Agent_Play("Blink");

}

function MouseTut_HowToMoveToNextScreen() {

        Agent_GestureAtElement(g.btnNext, "TopCenterWidth");

        var L_MouseTutTellMeHowToMoveToNextScreen1_Text = "Click Next to move to the next screen,";
        Agent_Speak(L_MouseTutTellMeHowToMoveToNextScreen1_Text);

        Agent_GestureAtElement(g.btnSkip, "TopCenterWidth");

        var L_MouseTutTellMeHowToMoveToNextScreen2_Text = "Or click Skip to skip this tutorial.";
        Agent_Speak(L_MouseTutTellMeHowToMoveToNextScreen2_Text);

        Agent_Play("Blink");

}

function Agent_MouseOver(elem) {

        // If we don't have Agent, we're done

        if (null == g_AgentCharacter)
                return;

        if (g_bAgentIgnoreEvents || g_bAgentInternalIgnoreEvents)
                return;

        // If the character is hidden, we're done

        if (!g_AgentCharacter.Visible)
                return;

        if (g_strAgentCurrentPage == "")
                return;

        Agent_StopAll();

        Agent_MoveToElement(elem, "TopCenterWidth", 0);

        Agent_StartLookingAtElement(elem, "Look" + "Down");

}
