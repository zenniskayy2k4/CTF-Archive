FROM solr:8.2.0

USER root

COPY setup.sh /docker-entrypoint-initdb.d/setup.sh
RUN chmod +x /docker-entrypoint-initdb.d/setup.sh

USER solr

ENTRYPOINT ["/docker-entrypoint-initdb.d/setup.sh"]
