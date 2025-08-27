import express from "express";
import bodyParser from "body-parser";
import pg from "pg";
import bcrypt from "bcrypt";
import passport from "passport";
import { Strategy } from "passport-local";
import session from "express-session";
import multer from "multer";
import path from "path";
import dotenv from "dotenv";


const port=3000;
const app=express();
const saltRounds=10;

dotenv.config();

app.use(express.static("public"));
app.use(bodyParser.urlencoded({extended:true}));
app.set("view engine", "ejs");
app.use(express.json());



app.use(session(
  {
    secret:"TOPSECRETWORD",
    resave:false,
    saveUninitialized:true,
    cookie:{
      maxAge:1000*60*60*24,
    }
  }
));

app.use(passport.initialize());
app.use(passport.session());

const db = new pg.Pool({
  user: process.env.DB_USER,
  host:process.env.DB_HOST,
  database:process.env.DB_NAME,
  password: process.env.DB_PASSWORD,
  port: process.env.DB_PORT,
});


app.get("/", (req, res) => {
  res.render("welcome"); 
});

//get route for welcome pg
app.get("/welcome", (req, res) => {
  res.render("welcome");
});

//get route for login
app.get("/login",(req,res)=>{
    res.render("login");
});

//get route for signup
app.get("/signup",(req,res)=>{
    res.render("signup");
});

//get route forr feed
app.get("/feed", async (req, res) => {
    if (!req.isAuthenticated()) {
        return res.redirect("/login");
    }

    try {
        // Fetch ALL posts for the feed, joining with user data
        const allPostsResult = await db.query(`
            SELECT 
                p.id,
                p.user_id,
                p.content,
                p.created_at,
                p.image_url,
                u.username,
                u.profile_pic,
                COALESCE((SELECT COUNT(*) FROM likes WHERE post_id = p.id), 0)::int AS likes,
                COALESCE((SELECT COUNT(*) FROM comments WHERE post_id = p.id), 0)::int AS comments_count
            FROM posts p
            JOIN users u ON p.user_id = u.id
            ORDER BY p.created_at DESC
        `);

        // Get the post count for the logged-in user specifically
        const postCountResult = await db.query("SELECT COUNT(*) FROM posts WHERE user_id = $1", [req.user.id]);
        const postCount = postCountResult.rows[0].count;

        const userWithPostCount = {
            ...req.user,
            post_count: postCount 
        };

        // Render the 'feed' view with all posts and the logged-in user's data
        res.render("feed", {
            posts: allPostsResult.rows, // Pass ALL posts here
            user: userWithPostCount,
            isOwner: true // The logged-in user is always the owner of their own profile
        });

    } catch (err) {
        console.error("Error fetching feed:", err);
        res.status(500).send("Internal Server Error");
    }
});

// GET all comments for a post
app.get("/comments/:postId", async (req, res) => {
  const { postId } = req.params;

  try {
    const result = await db.query(
      `
      SELECT c.content, c.created_at, u.username
      FROM comments c
      JOIN users u ON c.user_id = u.id
      WHERE c.post_id = $1
      ORDER BY c.created_at ASC
      `,
      [postId]
    );

    res.json(result.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Something went wrong" });
  }
});

//get route for user search
app.get("/search/user", async (req, res) => {
    const searchTerm = req.query.username;

    if (!searchTerm) {
        return res.status(400).json({ found: false, message: "Search term is required." });
    }

    try {
        let userResult;

        // Step 1: exact match
        const exactMatch = await db.query(
            `SELECT id, username, handle, bio, profile_pic, followers_count, following_count
             FROM users
             WHERE handle = $1`,
            [searchTerm]
        );

        if (exactMatch.rows.length > 0) {
            userResult = exactMatch.rows[0];
        } else {
            // Step 2: broad match
            const broadMatch = await db.query(
                `SELECT id, username, handle, bio, profile_pic, followers_count, following_count
                 FROM users
                 WHERE username ILIKE $1 OR handle ILIKE $1`,
                [`%${searchTerm}%`]
            );
            if (broadMatch.rows.length > 0) {
                userResult = broadMatch.rows[0];
            }
        }

        if (!userResult) {
            return res.status(404).json({ found: false, message: "User not found." });
        }

        // Default values
        let isOwner = false;
        let isFollowing = false;

        if (req.isAuthenticated()) {
            isOwner = req.user.id === userResult.id;

            if (!isOwner) {
                const followCheck = await db.query(
                    "SELECT 1 FROM follows WHERE follower_id = $1 AND following_id = $2",
                    [req.user.id, userResult.id]
                );
                isFollowing = followCheck.rows.length > 0;
            }
        }

        // ✅ Fetch this user's posts
        const postsResult = await db.query(
    `SELECT p.id, p.content, p.image_url, p.created_at,
            (SELECT COUNT(*) FROM likes l WHERE l.post_id = p.id) AS likes_count,
            (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comments_count
     FROM posts p
     WHERE p.user_id = $1
     ORDER BY p.created_at DESC`,
    [userResult.id]
);

        // Build response
        return res.status(200).json({
            found: true,
            user: userResult,
            posts: postsResult.rows,   // send posts
            postCount: postsResult.rows.length, // override stale post_count
            isOwner,
            isFollowing
        });
    } catch (err) {
        console.error("Database search error:", err);
        return res.status(500).json({ found: false, message: "Internal server error." });
    }
});


//login post route
app.post("/login",
  passport.authenticate("local",
    {
     successRedirect:"/feed",
  failureRedirect:"/login",
}));
 
passport.use(new Strategy(
  { usernameField: "email" },  
  async function verify(email, password, cb) {
    try {
      const result = await db.query("SELECT * FROM users WHERE email = $1", [email]);
      if (result.rows.length > 0) {
        const user = result.rows[0];
        const storedHashedPassword = user.password;

        bcrypt.compare(password, storedHashedPassword, (err, isMatch) => {
          if (err) {
            return cb(err);
          } else if (isMatch) {
            return cb(null, user);
          } else {
            return cb(null, false);
          }
        });

      } else {
        return cb(null, false);
      }
    } catch (err) {
      return cb(err);
    }
  }
));

// signup Post
app.post("/signup",async(req,res)=>{
  const name=req.body.name;
  const email=req.body.email;
  const password=req.body.password;
  try{
       const Checkresult= await db.query("SELECT * from users WHERE email = $1", [email]);
       if(Checkresult.rows.length>0){
        return res.redirect("/login");
       }
       else{
            bcrypt.hash(password,saltRounds ,async(err,hash)=>{
              if(err){
                console.log("Error hashing password:", err);
              }
              else{
                const result = await db.query(
  "INSERT INTO users (username, email, password) VALUES ($1, $2, $3) RETURNING *",
  [name, email, hash]
);
           console.log("User registered successfully");
           res.redirect("/login");
        
        }
      });
    }
  } catch (err) {
    console.log(err);
  }
});

// Set storage engine for Multer
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, "public/uploads"); // Save in public/uploads folder
  },
  filename: (req, file, cb) => {
    cb(null, Date.now() + path.extname(file.originalname)); // Unique filename
  }
});

const upload = multer({ storage });

// Handle post creation
app.post("/post", upload.single("postImage"), async (req, res) => {
  if (!req.isAuthenticated()) {
    return res.redirect("/login");
  }

  const userId = req.user.id;
  const content = req.body.content;
  const imageUrl = req.file ? `/uploads/${req.file.filename}` : null;

  try {
    await db.query(
      "INSERT INTO posts (user_id, content, image_url) VALUES ($1, $2, $3)",
      [userId, content, imageUrl]
    );
    await db.query(
      "UPDATE users SET post_count = post_count + 1 WHERE id = $1",
      [req.user.id]
    );
    res.redirect("/feed"); // Refresh feed
  } catch (err) {
    console.error("Error creating post:", err);
    res.sendStatus(500);
  }
});

//post route for likes
app.post("/like/:postId", async (req, res) => {
  if (!req.isAuthenticated()) {
    return res.status(401).json({ error: "Not logged in" });
  }

  const userId = req.user.id;
  const postId = req.params.postId;

  try {
    // Try inserting like
    await db.query(
      `INSERT INTO likes (user_id, post_id) VALUES ($1, $2)
       ON CONFLICT (user_id, post_id) DO NOTHING`,
      [userId, postId]
    );

    

    // Count likes after change
    const countRes = await db.query(
      "SELECT COUNT(*)::int AS likes FROM likes WHERE post_id = $1",
      [postId]
    );

    res.json({ likes: countRes.rows[0].likes });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Something went wrong" });
  }
});

//post route for comments
app.post("/comment/:postId", async (req, res) => {
  if (!req.isAuthenticated()) {
    return res.status(401).json({ error: "Not logged in" });
  }

  const userId = req.user.id;
  const postId = req.params.postId;
  const { text } = req.body;

  if (!text || text.trim() === "") {
    return res.status(400).json({ error: "Comment cannot be empty" });
  }

  try {
    await db.query(
      `INSERT INTO comments (user_id, post_id, content) VALUES ($1, $2, $3)`,
      [userId, postId, text]  // store text into the `content` column
    );

    const countRes = await db.query(
      "SELECT COUNT(*)::int AS comments_count FROM comments WHERE post_id = $1",
      [postId]
    );

    res.json({ comments_count: countRes.rows[0].comments_count });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Something went wrong" });
  }
});


const profileStorage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, "public/uploads/profile_pics"); // save to /public/uploads/profile_pics
  },
  filename: (req, file, cb) => {
    cb(null, Date.now() + path.extname(file.originalname)); // unique filename
  }
});
const uploadProfilePic = multer({ storage: profileStorage });

// Route: get profile page
app.get("/profile", async (req, res) => {
  if (!req.isAuthenticated()) {
    return res.redirect("/login");
  }

  try {
    const result = await db.query("SELECT id, username,handle,bio, profile_pic FROM users WHERE id = $1", [req.user.id]);
    const user = result.rows[0];

    const postCountResult = await db.query("SELECT COUNT(*) FROM posts WHERE user_id = $1", [req.user.id]);
        const postCount = postCountResult.rows[0].count;
    res.render("feed", { user ,postCount}); // you need a profile.ejs
  } catch (err) {
    console.error("Error fetching profile:", err);
    res.sendStatus(500);
  }
});

// Route: update profile pic 
app.post("/profile/update", uploadProfilePic.single("profile_pic_upload"), async (req, res) => {
    if (!req.isAuthenticated()) {
        return res.status(401).json({ success: false, message: "Not logged in" });
    }

    const { username, handle, bio } = req.body;
    const profilePicPath = req.file ? `/uploads/profile_pics/${req.file.filename}` : null;

    try {
        const result = await db.query(`
            UPDATE users
            SET 
                username    = COALESCE($1, username),
                handle      = COALESCE($2, handle),
                bio         = COALESCE($3, bio),
                profile_pic = COALESCE($4, profile_pic)
            WHERE id = $5
            RETURNING username, handle, bio, profile_pic;
        `, [username, handle, bio, profilePicPath, req.user.id]);
        
        res.json({ 
            success: true, 
            message: "Profile updated",
            user: result.rows[0]
        });

    } catch (err) {
        console.error("Profile update error:", err);
        res.status(500).json({ success: false, message: "Error updating profile" });
    }
});

// This assumes 'db' is your PostgreSQL client instance.
app.post("/follow/:id", async (req, res) => {
    // 1. Check if the user is authenticated.
    if (!req.isAuthenticated()) {
        return res.status(401).json({ success: false, message: "Authentication required." });
    }

    const followerId = req.user.id;
    const followingId = parseInt(req.params.id, 10);

    // 2. Prevent a user from following themselves.
    if (followerId === followingId) {
        return res.status(400).json({ success: false, message: "Cannot follow yourself." });
    }

    const client = await db.connect();
    try {
        await client.query('BEGIN');

  // 3. Check if the user is already following the target.
        const checkResult = await client.query(
            "SELECT 1 FROM follows WHERE follower_id = $1 AND following_id = $2",
            [followerId, followingId]
        );
        if (checkResult.rowCount > 0) {
            await client.query('ROLLBACK');
            return res.status(409).json({ success: false, message: "You are already following this user." });
        }

        // 4. Insert the new follow relationship.
        await client.query(
            "INSERT INTO follows (follower_id, following_id) VALUES ($1, $2)",
            [followerId, followingId]
        );

        // 5. Update the followers and following counts for both users.
        await client.query(
            "UPDATE users SET following_count = following_count + 1 WHERE id = $1",
            [followerId]
        );
        await client.query(
            "UPDATE users SET followers_count = followers_count + 1 WHERE id = $1 RETURNING followers_count",
            [followingId]
        );

        // 6. Get the updated counts to send back to the client.
        const updatedCounts = await client.query(
            "SELECT followers_count, following_count FROM users WHERE id = $1",
            [followingId]
        );
        const myUpdatedCounts = await client.query(
            "SELECT following_count FROM users WHERE id = $1",
            [followerId]
        );

        await client.query('COMMIT');

        // 7. Send a success response.
        res.status(200).json({
            success: true,
            message: "Successfully followed user.", 
            followerCount: updatedCounts.rows[0].followers_count,
            myFollowingCount: myUpdatedCounts.rows[0].following_count
        });
    } catch (err) {
        await client.query('ROLLBACK');
        console.error('Follow transaction failed:', err);
        res.status(500).json({ success: false, message: "Internal server error." });
    } finally {
        client.release();
    }
});

//delete route for follow unfolllow
app.delete("/follow/:id", async (req, res) => {
  if (!req.isAuthenticated()) {
    return res.status(401).json({ success: false, message: "Authentication required." });
  }

  const followerId = req.user.id;
  const followingId = parseInt(req.params.id, 10);

  if (followerId === followingId) {
    return res.status(400).json({ success: false, message: "Cannot unfollow yourself." });
  }

  const client = await db.connect();
  try {
    await client.query("BEGIN");

    const del = await client.query(
      "DELETE FROM follows WHERE follower_id = $1 AND following_id = $2",
      [followerId, followingId]
    );
    if (del.rowCount === 0) {
      await client.query("ROLLBACK");
      return res.status(409).json({ success: false, message: "You are not following this user." });
    }

    await client.query(
      "UPDATE users SET following_count = GREATEST(following_count - 1, 0) WHERE id = $1",
      [followerId]
    );
    await client.query(
      "UPDATE users SET followers_count = GREATEST(followers_count - 1, 0) WHERE id = $1",
      [followingId]
    );

    const updatedCounts = await client.query(
      "SELECT followers_count FROM users WHERE id = $1",
      [followingId]
    );
    const myUpdatedCounts = await client.query(
      "SELECT following_count FROM users WHERE id = $1",
      [followerId]
    );

    await client.query("COMMIT");

    return res.status(200).json({
      success: true,
      message: "Successfully unfollowed user.",
      followerCount: updatedCounts.rows[0].followers_count,
      myFollowingCount: myUpdatedCounts.rows[0].following_count
    });
  } catch (err) {
    await client.query("ROLLBACK");
    console.error("Unfollow transaction failed:", err);
    return res.status(500).json({ success: false, message: "Internal server error." });
  } finally {
    client.release();
  }
});

// //route for notification
// app.post('/api/follow', async (req, res) => {
//     if (!req.isAuthenticated()) {
//         return res.status(401).json({ message: 'Unauthorized' });
//     }

//     const { targetUserId } = req.body;
//     const currentUserId = req.user.id;

//     try {
//         // Step 1: Insert the new follower relationship
//         await db.query('INSERT INTO followers (follower_id, following_id) VALUES ($1, $2)', [currentUserId, targetUserId]);

//         // Step 2: Insert the follow notification
//         await db.query(
//             'INSERT INTO notifications (user_id, actor_id, type, is_read) VALUES ($1, $2, $3, false)',
//             [targetUserId, currentUserId, 'follow']
//         );

//         // Optional: Update the follower count for the target user
//         // You may have this logic in a separate place or a trigger in your database

//         res.status(200).json({ message: 'Followed successfully' });

//     } catch (error) {
//         console.error('Error following user:', error);
//         res.status(500).json({ message: 'Internal Server Error' });
//     }
// });

// //get route for notifications
// app.get('/api/notifications', async (req, res) => {
//     // Check if the user is authenticated
//     if (!req.isAuthenticated()) {
//         return res.status(401).json({ message: 'Unauthorized' });
//     }

//     try {
//         // Fetch all notifications for the logged-in user
//         const result = await db.query(
//             `SELECT 
//                 n.id,
//                 n.user_id,
//                 n.actor_id,
//                 n.type,
//                 n.post_id,
//                 n.is_read,
//                 n.created_at,
//                 u.username AS actor_username,
//                 u.profile_pic AS actor_profile_pic
//             FROM notifications n
//             JOIN users u ON n.actor_id = u.id
//             WHERE n.user_id = $1
//             ORDER BY n.created_at DESC`,
//             [req.user.id]
//         );

//         const notifications = result.rows;
        
//         // Return the notifications as a JSON response
//         res.json(notifications);

//     } catch (error) {
//         console.error('Error fetching notifications:', error);
//         res.status(500).json({ message: 'Internal Server Error' });
//     }
// });


passport.serializeUser((user, done) => {
  done(null, user.id);
});

passport.deserializeUser(async (id, done) => {
  try {
    const result = await db.query("SELECT * FROM users WHERE id = $1", [id]);
    done(null, result.rows[0]);
  } catch (err) {
    done(err, null);
  }
});

app.listen(port, (req,res) => {
  console.log(`Server is Running at http://localhost:${port}`);
});
