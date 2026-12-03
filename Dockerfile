FROM eclipse-temurin:27-jre
LABEL maintainer="gsasikumar@github"

COPY build/libs/forwardsecrecy.jar /forwardsecrecy.jar
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/forwardsecrecy.jar"]
