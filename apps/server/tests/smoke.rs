use laravel::testing::prelude::*;

#[laravel::test]
async fn health_endpoint_responds_ok(app: Application) {
    app.get("/up").await.assert_ok().assert_see("ok");
}
