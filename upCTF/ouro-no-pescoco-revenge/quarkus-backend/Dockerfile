FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /app
COPY pom.xml .
COPY src ./src
RUN mvn package -DskipTests -B

FROM eclipse-temurin:17-jre
WORKDIR /app
COPY --from=build /app/target/quarkus-app /app
COPY flag.txt /flag.txt

EXPOSE 8080
CMD ["java", "-jar", "quarkus-run.jar"]
