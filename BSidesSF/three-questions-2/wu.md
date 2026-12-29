Truy cập vào đường dẫn sau để xem trạng thái của trò chơi, lúc đó sẽ thấy được đáp án ở trường `character_name`, mỗi lần reset là đáp án thay đổi:

`user_id` là số id của bạn, có thể lấy được bằng cách truy cập vào xem cookies của trang web.

`https://three-questions-2-73c96518.challenges.bsidessf.net/debug/game-state?user_id=your_user_id`

Game state sẽ có dạng như sau:

```json
{"character_index":15,"character_name":"Motel Kamzoil","character_show":"Fiddler on the Roof","user_id":581}
```

Flag: `CTF{d3buggu3sseswith0utmess35}`