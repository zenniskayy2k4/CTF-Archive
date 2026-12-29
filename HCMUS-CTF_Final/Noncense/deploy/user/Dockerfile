FROM --platform=linux/amd64 node:24.0.1-slim

RUN apt-get update && apt-get install -y chromium
RUN rm -rf /var/lib/apt/lists/*

ADD https://github.com/Yelp/dumb-init/releases/download/v1.2.5/dumb-init_1.2.5_x86_64 /usr/local/bin/dumb-init
RUN chmod +x /usr/local/bin/dumb-init

RUN groupadd -r pptruser \
    && useradd -r -g pptruser -G audio,video pptruser \
    && mkdir -p /home/pptruser/Downloads \
    && chown -R pptruser:pptruser /home/pptruser

ENV FLAG="flag{this_is_a_fake_flag_for_testing_purposes_only_do_not_use_it_the_real_flag_is_also_very_long_just_for_your_information}"

WORKDIR /app

COPY ["package.json", "package-lock.json", "./"]
ENV PUPPETEER_SKIP_CHROMIUM_DOWNLOAD=true
RUN npm install --omit=dev
COPY --chown=pptruser:root index.mjs ./

USER pptruser

ENTRYPOINT ["dumb-init", "--"]
CMD ["node", "index.mjs"]
