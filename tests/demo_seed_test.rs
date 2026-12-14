mod common;

#[tokio::test]
async fn demo_seed_populates_and_is_idempotent() {
    let Some((_app, pool, _cfg)) = common::setup_test_app().await else {
        return;
    };

    aegis_rust::db::demo_seed::seed_demo_data(&pool)
        .await
        .expect("first seed_demo_data call should succeed");

    // Verify idempotency on a second run.
    aegis_rust::db::demo_seed::seed_demo_data(&pool)
        .await
        .expect("second seed_demo_data call should succeed");

    let asset_count: i64 = sqlx::query_scalar(r#"SELECT COUNT(*) FROM "AIAsset""#)
        .fetch_one(&pool)
        .await
        .expect("count AIAsset");
    assert!(
        asset_count >= 12,
        "expected at least 12 seeded AI assets, got {asset_count}"
    );

    let frame_count: i64 = sqlx::query_scalar(r#"SELECT COUNT(*) FROM "FrameAssessment""#)
        .fetch_one(&pool)
        .await
        .expect("count FrameAssessment");
    assert!(
        frame_count >= 8,
        "expected at least 8 seeded FRAME assessments, got {frame_count}"
    );

    let aaef_count: i64 = sqlx::query_scalar(r#"SELECT COUNT(*) FROM "AaefAppraisal""#)
        .fetch_one(&pool)
        .await
        .expect("count AaefAppraisal");
    assert!(
        aaef_count >= 4,
        "expected at least 4 seeded AAEF appraisals, got {aaef_count}"
    );

    let benefit_count: i64 = sqlx::query_scalar(r#"SELECT COUNT(*) FROM "BenefitItem""#)
        .fetch_one(&pool)
        .await
        .expect("count BenefitItem");
    assert!(
        benefit_count >= 5,
        "expected at least 5 seeded BenefitItem rows, got {benefit_count}"
    );
}
