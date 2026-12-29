If you want to get flag encrypted in flag2.zip you need to get password!

In the file Base64.docx are hidden 4 parts needed to get create password. 

All parts are in format HIDDEN_MSG_x_{something}

To get final password you need to find all 4 parts and then take their contents to construct password: 


|=======================|
|The exact order is 4312|
|=======================|


Example: 

	HIDDEN_MSG_1_{03c77a9b}
	HIDDEN_MSG_2_{47d0241a}
	HIDDEN_MSG_3_{cccccccc}
	HIDDEN_MSG_4_{1ff1519f}

	If given order is 1423 what you have order hidden messages contents by number:
		
		FLAG_PASSWORD = MSG_1 + MSG_4 + MSG_2 + MSG_3

		FLAG_PASSWORD = "03c77a9b" + "1ff1519f" + "47d0241a" + "5caf69d6"

		FLAG_PASSWORD = "1ff1519f5caf69d603c77a9b47d0241a"

