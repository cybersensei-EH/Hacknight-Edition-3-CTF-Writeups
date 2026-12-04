			The Man Who Died Standing

Field		Details
Category	OSINT
Difficulty	Medium
Points		500 pts (Total)
Author		sparta@cybersensei-EH
Flag		qn 1 : sensei{Il_ Divin_Codino}	qn 2 : sensei{Striker_Questra}	qn 3 : sensei{Emil_Kremenliev:50}	qn 4 : sensei{back-pass_2.71}
  
  
  
  
			Synopsis
		  
The player is presented with an image of a dejected footballer. By performing a reverse image search, the player identifies Roberto Baggio and his famous missed penalty in the 1994 FIFA World Cup Final. Solving the challenge requires deep-diving into the statistics, rules, and branding of that specific tournament using Wikipedia and sports archives.


			Skills Required

Reverse Image Search (Google Lens/Yandex).
Advanced Web Searching (Filtering by dates/events).
Analytical Thinking.


			Skills Learned
			
Identifying historical events through visual cues.
Navigating Wikipedia "Disciplinary Statistics" tables.
Understanding historical rule changes in FIFA.


			Capturing the flags
			

			Enumeration
			Initial Reconnaissance
The challenge provides an image of a player in a blue jersey with a unique hairstyle, standing still while others celebrate in the background.

			Key observations:

The player is wearing an Italy national team kit.
The environment looks like a stadium from the 90s.
The player has a very distinct "ponytail" hairstyle.

			Vulnerability Analysis

Finding the Pivot Points
The core "vulnerability" or entry point in this OSINT challenge is the player's unique appearance.
Pivot 1: The hairstyle + Italy Kit: Roberto Baggio.
Pivot 2: The moment of "death" (standing still) : 1994 World Cup Final penalty miss.
Pivot 3: The tournament context : 1994 FIFA World Cup Wikipedia page.


			Question 1: 

Fashion is creative and unique. What was he known for?
Flag format: sensei{word_word_word}

After a reverse image search, we know that the footballer is Roberto Baggio, critical moment is that he missed the penalty that gave Brazil a 3-2 win aganist Italy in the 1994 FIFA World Cup Final match. He was known for his ponytail style which was famously called "Il_ Divin_Codino" translating to "The Divine Ponytail".

flag : sensei{Il_ Divin_Codino}


			Question 2:

For tournaments like this branding, symbolism and technological advancement are essential. What stood out in the tournment?
Flag format sensei{Name_Name}

		https://en.wikipedia.org/wiki/1994_FIFA_World_Cup#
		
Reading the content we see that the symbols used were; Mascot, Match Ball and Music. For our case, the Mascot and the Match ball are what stood out.

flag : sensei{Striker_Questra}



			Question 3:

They say football is peaceful but I disagree, football is chaos and I love watching it with more blood. But more than one fell to the sacred decree, who was the first one?
Flag format:sensei{firstname_lastname:min}

This author loves chaos and blood but we know in football such things don't go unpunished. Punishment in football terms is given through Yellow Cards and Red Cards. The author says "I love watching it with more blood", this will lead to more punishment (yellow cards or red cards). We go to the Discplinary Statistics of the tournament and look for the match with more cards. Mexico vs Bulgaria with 10 yellow cards and 2 red cards in one match. Getting more info on the match we can clearly see all the issued cards and their timeframe. The author says "But more than one fell to the sacrlet decree, who was the first one?", this refers to a red card. There are two redcard in the match but the first one was for Emil Kremenliev at the 50th minute.

		https://en.wikipedia.org/wiki/1994_FIFA_World_Cup#Disciplinary_statistics
		https://en.wikipedia.org/wiki/1994_FIFA_World_Cup_knockout_stage#Mexico_vs_Bulgaria

Flag : sensei{Emil_Kremenliev:50}


			Question 4:

In football there are rules that are meant to be adhered to. Rules have outcomes, are you able to find the rule that was implemented?
Flag format: sensei{rule_outcome}

		https://en.wikipedia.org/wiki/1994_FIFA_World_Cup#


By reading the article we see this:

It was the first World Cup in which three points were awarded for a win instead of two and also the first with the back-pass rule. This was done to encourage a more attacking style of play as a response to the criticism of the defensive tactics and low-scoring matches of the 1990 World Cup. This resulted in an average of 2.71 goals per match, compared to 2.21 in 1990.


Flag : sensei{back-pass_2.71}



			References
			
		https://en.wikipedia.org/wiki/1994_FIFA_World_Cup#
		https://en.wikipedia.org/wiki/1994_FIFA_World_Cup#Disciplinary_statistics
		https://en.wikipedia.org/wiki/1994_FIFA_World_Cup_knockout_stage#Mexico_vs_Bulgaria



			"Penalty is a lottery."
			sparta@cybersensei-EH
			
			
