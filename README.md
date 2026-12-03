# Rahasya 

[![Codacy Badge](https://app.codacy.com/project/badge/Grade/8d51e12ebfff45c1a212af0f38aaa0cc)](https://www.codacy.com/gh/Sahamati/rahasya/dashboard?utm_source=github.com&amp;utm_medium=referral&amp;utm_content=Sahamati/rahasya&amp;utm_campaign=Badge_Grade)

The project aims to simplify the usage of ECC curve (curve25519) with Diffie-Hellman Key exchange.  
The work is inline with the Account Aggregator Specification.

__NOTE__: This project is moved from gsasikumar/forwardsecrecy as on 25/08/2021

## Getting Involved / Contributing

To contribute, simply make a pull request and add a brief description of your addition or change. For
more details, check the [contribution guidelines](.github/CONTRIBUTING.md).

## Run the Java service

Install JDK 27 and run the following from the repository root. The Gradle wrapper downloads the pinned Gradle distribution on first use.

```sh
./gradlew build
java -jar build/libs/forwardsecrecy.jar
```

Use `./gradlew test` to run the tests or `./gradlew bootRun` to start the service directly. The [Swagger UI](http://localhost:8080/swagger-ui.html) serves the [OpenAPI 3 document](http://localhost:8080/v3/api-docs).

## Run with Docker

Build the Java application first, then build and run the image.

```sh
./gradlew build
docker build -t rahasya:local .
docker run --rm -p 8080:8080 rahasya:local
```

The previously published `gsasikumar/forwardsecrecy:V1.2` image is listed on [Docker Hub](https://hub.docker.com/r/gsasikumar/forwardsecrecy/tags).
