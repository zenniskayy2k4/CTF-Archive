# Start from a Go base image
FROM golang:1.23-alpine

# Set the working directory
WORKDIR /app

# Copy the Go module files
COPY go.mod go.sum ./

# Download dependencies
RUN go mod download

# Copy the source code
COPY *.go ./

# Set the entrypoint
ENTRYPOINT [ "go", "run", "."]
