FROM php:7.4-apache
COPY ./src /var/www/html/
RUN mkdir -p /var/www/html/records
RUN chmod 777 /var/www/html/records
COPY ./flag.txt /flag.txt
EXPOSE 80