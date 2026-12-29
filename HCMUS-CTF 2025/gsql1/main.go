package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/bwmarrin/discordgo"
	_ "modernc.org/sqlite"
)

var (
	userLastMessage = make(map[string]time.Time)
	mutex           = &sync.Mutex{}
)

func main() {
	// Read Discord token from environment variable
	discordToken := os.Getenv("DISCORD_TOKEN")
	if discordToken == "" {
		fmt.Println("Error: DISCORD_TOKEN environment variable not set.")
		return
	}

	// Create a new Discord session
	dg, err := discordgo.New("Bot " + discordToken)
	if err != nil {
		fmt.Println("Error creating Discord session:", err)
		return
	}

	// Initialize the database
	err = InitializeDatabase()
	if err != nil {
		fmt.Println("Error initializing database:", err)
		return
	}

	// Add a handler for the messageCreate event
	dg.AddHandler(messageCreate)

	// Open a websocket connection to Discord
	err = dg.Open()
	if err != nil {
		fmt.Println("Error opening connection:", err)
		return
	}

	// Wait here until CTRL-C or other term signal is received
	fmt.Println("Bot is now running. Press CTRL-C to exit.")
	sc := make(chan os.Signal, 1)
	signal.Notify(sc, syscall.SIGINT, syscall.SIGTERM, os.Interrupt, syscall.SIGTERM)
	<-sc

	// Cleanly close down the Discord session
	dg.Close()
}

func messageCreate(s *discordgo.Session, m *discordgo.MessageCreate) {
	// Ignore all messages created by the bot itself
	if m.Author.ID == s.State.User.ID {
		return
	}

	// Ignore messages from servers
	if m.GuildID != "" {
		return
	}

	// Time check
	loc, err := time.LoadLocation("Asia/Ho_Chi_Minh") // UTC+7
	if err != nil {
		log.Println("Error loading location:", err)
		s.ChannelMessageSend(m.ChannelID, "Error checking time.")
		return
	}
	deadline := time.Date(2025, time.July, 19, 8, 0, 0, 0, loc)

	if time.Now().Before(deadline) {
		s.ChannelMessageSend(m.ChannelID, "You’re a bit early, bro. Wait until 7/19/2025 at 8:00:00 AM UTC+07:00, okay?")
		return
	}

	// Rate limiting
	mutex.Lock()
	lastMessageTime, ok := userLastMessage[m.Author.ID]
	if ok && time.Since(lastMessageTime) < 30*time.Second {
		remaining := 30*time.Second - time.Since(lastMessageTime)
		s.ChannelMessageSend(m.ChannelID, fmt.Sprintf("You're going too fast—please wait %s before sending your next message.", remaining.Round(time.Second)))
		mutex.Unlock()
		return
	}
	userLastMessage[m.Author.ID] = time.Now()
	mutex.Unlock()

	if m.Content == "" {
		return
	}

	if m.Content == "ping" {
		s.ChannelMessageSend(m.ChannelID, "Pong!")
		return
	}

	// Process the user's query using Gemini
	sqlQuery, err := QueryGemini(m.Content)
	if err != nil {
		s.ChannelMessageSend(m.ChannelID, "Error querying Gemini: "+err.Error())
		return
	}
	// Execute the SQL query
	results, err := QueryDatabase(sqlQuery)
	if err != nil {
		s.ChannelMessageSend(m.ChannelID, "Error executing SQL \""+sqlQuery+"\": "+err.Error())
		return
	}

	// Log the interaction
	logMessage := fmt.Sprintf("User: %s (%s) | Message: %s | SQL Query: %s | Response: %s", m.Author.Username, m.Author.ID, m.Content, sqlQuery, results)
	writeLog(logMessage)

	// Send the results back to the Discord channel
	s.ChannelMessageSend(m.ChannelID, results)
}

func writeLog(message string) {
	logFile, err := os.OpenFile("./data/discord_log.txt", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		log.Println("Error opening log file:", err)
		return
	}
	defer logFile.Close()

	logger := log.New(logFile, "", log.LstdFlags)
	logger.Println(message)
}
