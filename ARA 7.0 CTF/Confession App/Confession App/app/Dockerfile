FROM maven:3.8.4-eclipse-temurin-17 AS build
WORKDIR /app
COPY pom.xml .
RUN mvn dependency:go-offline
COPY src ./src
RUN mvn package -DskipTests

FROM eclipse-temurin:17-jdk
WORKDIR /app
COPY --from=build /app/target/*.jar app.jar

COPY flag.txt flag.txt

RUN mv flag.txt /flag-$(cat /proc/sys/kernel/random/uuid).txt

EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]
