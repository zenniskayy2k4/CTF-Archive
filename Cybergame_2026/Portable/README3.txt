If you want to get flag encrypted in flag3.zip you need to get password!

In the file PBES-512.pdf are hidden 4 parts needed to get create password. 

All parts are in format HIDDEN_MSG_x_{something}

To get final password you need to find all 4 parts and then take their contents to construct password: 


|=======================|
|The exact order is 4321|
|=======================|


Example: 

	HIDDEN_MSG_1_{4abcc69f}
	HIDDEN_MSG_2_{b100bf91}
	HIDDEN_MSG_3_{0a6899cf}
	HIDDEN_MSG_4_{85add2c0}

	If given order is 1423 what you have order hidden messages contents by number:
		
		FLAG_PASSWORD = MSG_4 + MSG_3 + MSG_2 + MSG_1

		FLAG_PASSWORD = "85add2c0" + "0a6899cf" + "b100bf91" + "4abcc69f"

		FLAG_PASSWORD = "85add2c00a6899cfb100bf914abcc69f"

